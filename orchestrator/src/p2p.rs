//! P2P layer for order flow replication between operators.
//!
//! Uses libp2p gossipsub:
//! - Sequencer publishes order batches
//! - Validators subscribe and replay deterministically
//! - Any operator can request cross-signing via signing relay
//!
//! Topics: "perp-dex/<escrow r-address>/<suffix>" for every suffix in `ALL_TOPIC_SUFFIXES`
//! (orders, election, signing, events, path-a/*, cluster/dkg-step) — namespaced per cluster.

use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::time::{Duration, Instant};

use std::path::Path;

use anyhow::{Context, Result};
use libp2p::{
    futures::StreamExt,
    gossipsub, identify,
    identity::Keypair,
    noise, request_response,
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp, yamux, Multiaddr, PeerId, Swarm, SwarmBuilder,
};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};

use crate::election::ElectionMessage;
use crate::pool_path_a_client::ShareEnvelopeV2;

/// Load a libp2p Ed25519 identity from `path` if it exists, otherwise
/// generate a fresh one and persist it.
///
/// File format: protobuf-encoded keypair as produced by
/// `Keypair::to_protobuf_encoding()`. The file is created with mode 0600 to
/// keep the private key out of casual reach.
pub fn load_or_create_identity(path: &Path) -> Result<Keypair> {
    if let Ok(bytes) = std::fs::read(path) {
        match Keypair::from_protobuf_encoding(&bytes) {
            Ok(kp) => {
                info!(path = %path.display(), "loaded persistent libp2p identity");
                return Ok(kp);
            }
            Err(e) => {
                warn!(
                    path = %path.display(),
                    error = %format!("{e:#}"),
                    "existing identity file is corrupt — generating a new one"
                );
            }
        }
    }
    let kp = Keypair::generate_ed25519();
    let encoded = kp
        .to_protobuf_encoding()
        .context("failed to encode generated keypair")?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).ok();
        }
    }
    std::fs::write(path, &encoded)
        .with_context(|| format!("failed to write identity to {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    info!(path = %path.display(), "generated new persistent libp2p identity");
    Ok(kp)
}

// ── Message types ───────────────────────────────────────────────

/// Order batch published by sequencer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrderBatch {
    /// Monotonically increasing sequence number.
    pub seq_num: u64,
    /// Orders in this batch.
    pub orders: Vec<OrderMessage>,
    /// SHA-256 of state after applying this batch.
    pub state_hash: String,
    /// Unix timestamp (seconds).
    pub timestamp: u64,
    /// Sequencer's peer ID (for verification).
    pub sequencer_id: String,
}

/// WHAT AUTHORISED A REPLICATED ORDER, carried so a validator can check it for ITSELF
/// instead of taking the sequencer's word that a user placed it.
///
/// Mirrors `trading::OrderAuthorization` on the wire. `ProtocolVault` is explicit rather
/// than expressed as an absent field, because "no authorisation present" and "authorised
/// by the protocol" must not look the same to a receiver — the first is a refusal.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WireOrderAuthorization {
    /// The user's own per-order signature. A validator verifies it against the order's
    /// terms; a binding that verifies for DIFFERENT terms proves nothing about this order.
    ClientSigned(crate::auth::OrderSignatureBinding),
    /// A protocol-owned vault quote — no user behind it, nothing to verify yet. See
    /// `trading::OrderAuthorization::ProtocolVault` for the open question.
    ProtocolVault,
}

/// Verify that a replicated order was genuinely authorised by its owner, FOR THESE TERMS.
///
/// A signature alone proves only that the user signed *something*. The terms check is what
/// binds it to this order: without it the sequencer could attach a real binding from a
/// small order to a large one, and every downstream check would pass. Same shape as the
/// withdrawal co-sign's amount==claim bind.
///
/// Numeric terms are compared as VALUES, not strings: the batch carries an FP8 rendering
/// while the client signed whatever it typed ("0.55" vs "0.55000000"), and a string
/// comparison would reject honest orders while proving nothing extra.
///
/// Returns Ok only for an order a validator may replay as the user's own.
pub fn verify_replicated_order(
    order: &OrderMessage,
    vault_user_ids: &[String],
) -> Result<(), String> {
    let Some(auth) = &order.authorization else {
        return Err("no authorization carried — order is UNVERIFIED".to_string());
    };
    let binding = match auth {
        // A vault quote has no user behind it, so there is no signature to check — which
        // means a compromised sequencer could label ANY order `ProtocolVault` and every
        // validator would take it. It does not need the vault singleton to be running to
        // do that: the flag governs the honest producer, not our acceptance. So narrow it
        // to the vault user ids THIS node's own config enables. With no vault configured
        // that set is empty and every such order is refused, which is the state of the
        // testnet cluster today.
        //
        // Still not derivation — a quote from a configured vault id is accepted on its
        // label, and its PRICE is unchecked. Deriving `mark ± spread` from own mark and
        // inventory is the real fix; see trading::OrderAuthorization::ProtocolVault.
        WireOrderAuthorization::ProtocolVault => {
            return if vault_user_ids.iter().any(|u| u == &order.user_id) {
                Ok(())
            } else {
                Err(format!(
                    "vault quote from {} — not a vault this node has configured",
                    order.user_id
                ))
            }
        }
        WireOrderAuthorization::ClientSigned(b) => b,
    };

    crate::auth::verify_signature_only(binding)?;
    if binding.signer_address != order.user_id {
        return Err(format!(
            "signer {} is not the order owner {}",
            binding.signer_address, order.user_id
        ));
    }

    let body: serde_json::Value = {
        let raw = hex::decode(&binding.signed_body_hex).map_err(|_| "signed body is not hex")?;
        serde_json::from_slice(&raw).map_err(|_| "signed body is not JSON")?
    };
    let sget = |k: &str| {
        body.get(k)
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string()
    };

    if sget("user_id") != order.user_id {
        return Err("signed body names a different user".to_string());
    }
    let signed_side = crate::api::parse_side(&sget("side")).map_err(|e| e.to_string())?;
    if format!("{signed_side}") != order.side {
        return Err(format!(
            "signed side {signed_side} != replicated side {}",
            order.side
        ));
    }
    let num = |s: &str| {
        s.parse::<crate::types::FP8>()
            .map(|f| f.raw())
            .unwrap_or(i64::MIN)
    };
    if num(&sget("size")) != num(&order.size) {
        return Err("signed size does not match the replicated size".to_string());
    }
    // A market order carries no price in the signed body; only a priced order is checked.
    let signed_price = sget("price");
    if !signed_price.is_empty() && num(&signed_price) != num(&order.price) {
        return Err("signed price does not match the replicated price".to_string());
    }
    let signed_lev = body.get("leverage").and_then(|v| v.as_u64()).unwrap_or(1) as u32;
    if signed_lev != order.leverage {
        return Err("signed leverage does not match the replicated leverage".to_string());
    }
    Ok(())
}

/// Single order within a batch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrderMessage {
    pub order_id: u64,
    pub user_id: String,
    pub side: String,
    pub order_type: String,
    pub price: String,
    pub size: String,
    pub leverage: u32,
    pub status: String,
    /// Fills produced by this order.
    pub fills: Vec<FillMessage>,
    /// What authorised this order. `#[serde(default)]` so a message from an older peer
    /// still decodes — but a receiver must treat `None` as UNVERIFIED, never as fine.
    #[serde(default)]
    pub authorization: Option<WireOrderAuthorization>,
}

/// Fill (trade) produced by matching.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FillMessage {
    pub trade_id: u64,
    pub maker_order_id: u64,
    pub taker_order_id: u64,
    pub maker_user_id: String,
    pub price: String,
    pub size: String,
    pub taker_side: String,
}

// ── Signing relay messages ──────────────────────────────────────

/// Messages for cross-operator signing via P2P.
/// Replaces direct HTTP calls to remote enclaves — enclave stays localhost-only.
///
/// X-C1 hardening: the request carries the full unsigned XRPL tx, not a
/// pre-computed hash. Receivers re-derive `multi_signing_hash` locally
/// and reject the request if the tx fails policy (non-Payment, wrong
/// escrow Account, destination == escrow, etc.). A hash-only API made
/// `/pool/sign` a blind signing oracle: any gossipsub peer could publish
/// `multi_signing_hash(Payment(to=attacker))` and collect quorum
/// signatures. Sending the tx forces every signer to see what it's
/// actually signing.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SigningMessage {
    Request {
        request_id: String,
        requester_peer_id: String,
        /// Unsigned XRPL tx JSON (SigningPubKey must be ""). Receivers
        /// re-derive the multi_signing_hash from this — the hash is
        /// never trusted from the wire.
        unsigned_tx: serde_json::Value,
        /// Hex of the signer's 20-byte AccountID used in
        /// multi_signing_hash. Must match the receiver's local signer.
        signer_account_id_hex: String,
        signer_xrpl_address: String,
        /// β4 Thread A (AC-β4-A1): for a `SignerListSet` the enclave's
        /// governance path REQUIRES the β1 off-chain quorum bundle proving
        /// the cluster authorised this membership epoch — the receiver
        /// forwards it verbatim to `/v1/pool/sign/governance-signerlistset`.
        /// `None` for value (`Payment`) requests, which need no bundle.
        /// `#[serde(default)]` so a message without the field still decodes.
        #[serde(default)]
        quorum_bundle: Option<String>,
        /// NO-BLIND CO-SIGN (audit 2026-09-25). For a `Payment` the receiving enclave
        /// will not sign on the blob alone: it checks the user and the amount against
        /// its OWN sealed state first, and it cannot do that without being told which
        /// user and how much. Mirrors `quorum_bundle` exactly — required for one
        /// transaction type, `None` for the other, and its absence is a REJECTION
        /// rather than a fallback to signing blind.
        ///
        /// `amount_fp8` is a raw FP8 integer as a decimal string, never "1.0": the
        /// enclave compares it to the blob's Amount exactly, and a second decimal
        /// parser on this wire is precisely the disagreement the check exists to catch.
        #[serde(default)]
        withdrawal_user_id: Option<String>,
        #[serde(default)]
        withdrawal_amount_fp8: Option<String>,
        /// Scope C: the user's authorisation of this Payment, verbatim (see SigningRelay).
        #[serde(default)]
        withdrawal_auth: Option<crate::withdraw_auth::WithdrawAuth>,
    },
    Response {
        request_id: String,
        signer_xrpl_address: String,
        der_signature: Option<String>,
        compressed_pubkey: Option<String>,
        error: Option<String>,
    },
    /// REQ-8 PRG-2 part 3/4: Path A migration delegation request.
    /// Each operator's local enclave signs (domain || mrenclave_new
    /// || ceremony_nonce) with their pool account key, contributing a
    /// signature toward the M-of-N quorum that authorises the migration.
    ///
    /// X-C1 hardening parity with the XRPL Request variant: the
    /// receiver re-derives `SHA-256(domain || mrenclave_new || ceremony_nonce)`
    /// LOCALLY from the bytes carried here — never trusts a hash on
    /// the wire. domain string is fixed at `"PATHA_DELEGATION_v1"`
    /// (REQ-7 amendment 2026-05-07 (b)); mrenclave_new + ceremony_nonce
    /// are 32-byte raw bytes hex-encoded.
    ///
    /// `request_id` MUST start with the prefix `"pa-delegation-"`
    /// so Response routing on the receiver side can distinguish
    /// delegation responses (mpsc, multi-responder) from XRPL multisig
    /// responses (oneshot, single addressee).
    PathADelegationRequest {
        request_id: String,
        requester_peer_id: String,
        /// 64-char hex of the new MRENCLAVE the operator quorum is
        /// authorising for migration.
        mrenclave_new_hex: String,
        /// 64-char hex of the 32-byte ceremony_nonce.
        ceremony_nonce_hex: String,
        /// Hex of the signer's 20-byte AccountID — receiver checks
        /// this matches the local signer; mismatch → silently skip
        /// (gossipsub broadcast; not for us).
        signer_account_id_hex: String,
        signer_xrpl_address: String,
    },
    /// β1 (perp β-retrofit) off-chain membership-epoch authorisation request.
    /// Mirrors `PathADelegationRequest`: broadcast to all peers, each operator's
    /// local pool key signs over a LOCALLY re-derived
    /// `compute_membership_message_hash`. X-C1 parity: the full proposed signer
    /// set + quorum travel on the wire so every co-signer SEES the membership
    /// they authorise; the message hash is never trusted from the wire. The
    /// collected quorum bundle is the SAME wire format the enclave's
    /// `seal_verify_quorum_bundle` consumes.
    ///
    /// `request_id` MUST start with `"beta1-membership-"` so Response routing
    /// forwards to the membership collector's mpsc (multi-responder), not the
    /// XRPL multisig oneshot.
    MembershipEpochRequest {
        request_id: String,
        requester_peer_id: String,
        /// 20-byte escrow AccountID, lowercase hex (no `0x`).
        escrow_hex: String,
        proposed_epoch: u64,
        /// 32-byte hash-chain link to the CURRENT epoch, lowercase hex.
        prev_epoch_hash_hex: String,
        /// Full proposed signer set — receiver re-derives `set_hash` (X-C1).
        new_signers: Vec<MembershipSignerWire>,
        new_quorum: u32,
        /// decision (b): the operator-authorized transition descriptor, carried to every node so
        /// each validates it in its OWN enclave before consenting. `op`, the 32-byte member being
        /// added (lowercase hex, all-zero for REMOVE/SET), and the concatenated 64-byte ed25519
        /// descriptor signature(s) (lowercase hex). The receiver never trusts these — the enclave
        /// verifies them against the baked governance key.
        #[serde(default)]
        op: u8,
        #[serde(default)]
        new_member_mrenclave_hex: String,
        #[serde(default)]
        descriptor_sigs_hex: String,
    },
    /// β4 Thread B — an operator-quorum request to authorise a MRENCLAVE
    /// allowlist operation (governance) OR to attest a reproducible build
    /// (repro). Same multi-responder shape as `MembershipEpochRequest`: each
    /// operator's local pool key signs over a message its OWN enclave re-derives
    /// from the STRUCTURED fields below (never a wire-supplied digest). The two
    /// `kind`s sign different messages, which is why one variant carries the
    /// union of fields and the receiver selects the enclave route by `kind`.
    ///
    /// `request_id` MUST start with `"mrenclave-gov-"` so the response router
    /// forwards replies to the governance collector's mpsc.
    MrenclaveGovernanceRequest {
        request_id: String,
        requester_peer_id: String,
        kind: MrenclaveSignKind,
        /// 32-byte target measurement, lowercase hex.
        mrenclave_hex: String,
        /// Governance only (ignored for repro): 1=add, 2=remove.
        op: u8,
        /// Governance only: the allowlist epoch this operation proposes.
        proposed_epoch: u64,
        /// Governance only: 32-byte chain link to the current allowlist head.
        prev_allowlist_hash_hex: String,
    },
    /// β3.2b apply-broadcast. After the initiator has collected ONE quorum
    /// bundle (β1) and confirmed ONE projection (β2), it broadcasts the SAME
    /// apply payload to every node, and each node applies it to its OWN loopback
    /// enclave. The enclaves are loopback-only (X-C1: `/pool/sign` is never
    /// network-exposed), so the apply CANNOT be an HTTP POST to a remote
    /// enclave — it must ride p2p, each node applying locally. This realises the
    /// cluster-wide (P) single-successor: one bundle, one broadcast, applied
    /// identically everywhere.
    ///
    /// `request_id` MUST start with `"beta-apply-"` so Response (ack) routing
    /// forwards to the apply collector's mpsc (multi-responder).
    MembershipApply {
        request_id: String,
        requester_peer_id: String,
        payload: MembershipApplyPayload,
    },
    /// #131 AC-BASE-2″ P2-c SPV ceremony. The retired scalar request (#131 R-1) shipped a
    /// host FIGURE each receiver re-queried; this ships ONE validator-quorum-attested proof
    /// blob; each receiver's enclave SPV-VERIFIES it and cosigns the figure IT derives — the
    /// independence is the on-chain validator quorum inside the blob, not N separate
    /// re-queries. escrow/issuer are pinned in-enclave, never on the wire.
    ///
    /// `request_id` MUST start with `"reserves-spv-"` so the response router forwards replies
    /// to the SPV baseline collector's mpsc.
    /// #131 §6 UNL POLICY cosign request. Carries only the two dials governance still sets.
    /// The receiver does NOT simply sign them: it checks the proposed freshness anchor
    /// against ITS OWN validated ledger (Q-UNL-4) and the quorum against the ≥80% floor,
    /// then has its enclave RE-DERIVE the policy hash from the fields.
    ///
    /// `request_id` MUST start with `"unl-policy-"` for response routing.
    UnlPolicyRequest {
        request_id: String,
        requester_peer_id: String,
        /// #225 E2: sign on the LOG domain (`PERP_UNL_LOG_POLICY_v1`, the replicated log's trust
        /// section) instead of this node's own sealed record. Absent = false (the node domain).
        #[serde(default)]
        log_domain: bool,
        proposed_epoch: u64,
        /// digest of the CURRENT sealed record — chains updates, replay-proof.
        prev_unl_hash_hex: String,
        pinned_ledger_seq: u64,
        quorum_num: u32,
        quorum_den: u32,
    },
    /// #131 sweep Finding 2 — READ-ONLY cluster UNL status query. Carries no
    /// proposal and changes nothing: each peer reports the §6 record ITS OWN
    /// enclave currently holds, so an operator can see whether the cluster
    /// agrees. It is an indicator, never a gate — Q-FORK-3 ruled the existing
    /// split accept-and-document, and gating on it would halt a cluster we have
    /// decided to run forked.
    ///
    /// `request_id` is the exact key the requester's `pending_unl_status` map is
    /// waiting on; unlike the signing siblings this does NOT route by prefix,
    /// because the prefix chain only ever sees `SigningMessage::Response`.
    UnlStatusRequest {
        request_id: String,
        requester_peer_id: String,
    },
    /// Reply to `UnlStatusRequest`. Reports rather than signs, so it carries the
    /// record fields instead of a signature. `error` is set when the responding
    /// node could not read its own record — a node that cannot answer must be
    /// distinguishable from one that agrees.
    UnlStatusResponse {
        request_id: String,
        signer_xrpl_address: String,
        unl_epoch: u64,
        digest_hex: String,
        pinned_ledger_seq: u64,
        live_validators: u32,
        error: Option<String>,
    },
    SpvBaselineRequest {
        request_id: String,
        requester_peer_id: String,
        /// The full XSPV transport blob (header + validations + escrow proof), lowercase hex.
        proof_blob_hex: String,
        /// The agreed operator-capital excluded set (20-byte AccountID hex strings). MUST be
        /// identical for every cosigner + the applier, or the bound excluded_senders_hash —
        /// and thus the cosigned message — diverges.
        excluded_hex: Vec<String>,
    },
    /// #131 AC-BASE-2″ P2-c SPV baseline APPLY-broadcast. Parallels `MembershipApply`:
    /// after the driver has assembled ONE 2-of-N cosignature bundle (via
    /// `SpvBaselineRequest`) and asserted diversity, it broadcasts the SAME untrusted
    /// proof + bundle to every node, and each node applies it to its OWN loopback enclave
    /// (`reserves_spv_apply`). The enclave RE-VERIFIES the SPV proof and the 2-of-N bundle
    /// in-enclave before sealing and has no role gate, so broadcasting the untrusted bytes
    /// is safe — each node independently re-derives and seals its OWN `reserves_ledger_floor`
    /// (the leader-only apply left validators unsealed → they later failed to arm with -84).
    /// The enclaves are loopback-only (X-C1), so the apply CANNOT be an HTTP POST to a remote
    /// enclave — it must ride p2p, each node applying locally.
    ///
    /// `request_id` MUST start with `"beta-apply-"` so Response (ack) routing forwards to the
    /// apply collector's mpsc (multi-responder), exactly like `MembershipApply`.
    SpvBaselineApply {
        request_id: String,
        requester_peer_id: String,
        /// The full XSPV transport blob, lowercase hex (untrusted — re-verified in-enclave).
        proof_blob_hex: String,
        /// The assembled 2-of-N wire bundle `seal_verify_quorum_bundle_with_set` consumes, hex.
        bundle_hex: String,
        /// The diversity source fingerprints the sealed baseline marker records.
        fingerprints: Vec<String>,
        /// The agreed operator-capital excluded set (20-byte AccountID hex). MUST match what
        /// the cosigners used, or the bound excluded_senders_hash — and the re-derived figure —
        /// diverges.
        excluded_hex: Vec<String>,
    },
}

/// One signer in a β1 membership-epoch transition, as carried on the wire.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MembershipSignerWire {
    /// 20-byte XRPL AccountID, lowercase hex (no `0x`).
    pub account_id_hex: String,
    pub weight: u32,
}

/// β3.2b — what a `MembershipApply` broadcast tells each node to apply to its
/// LOCAL enclave: either the β1 epoch seal or the β2 projection confirmation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum MembershipApplyPayload {
    /// Apply `ecall_seal_membership_epoch` locally (the SAME statement + bundle
    /// on every node — the (P) single-successor).
    Seal {
        escrow_hex: String,
        proposed_epoch: u64,
        prev_epoch_hash_hex: String,
        new_signers: Vec<MembershipSignerWire>,
        new_quorum: u32,
        quorum_bundle_hex: String,
        /// REQ-β3.2c-impl (D-2, RESP-β3.2c Q2 "widen the wire"): the OUTGOING
        /// (M-1) set whose quorum SIGNED this M transition — carried so every
        /// node can persist the COMPLETE retention tuple from the apply alone
        /// (no chaining across transitions, no init-from-sealed-state endpoint).
        /// A retention CONVENIENCE only: on a join the newcomer re-verifies the
        /// M-1 quorum sigs against whatever attesting set it is given, so a wrong
        /// set here can at worst make a later export fail — never forge a
        /// membership. `#[serde(default)]` for rolling safety: an older node's
        /// Seal without these deserializes to an empty attesting set (that node
        /// just cannot serve a join until the next change re-populates its row).
        #[serde(default)]
        attesting_signers: Vec<MembershipSignerWire>,
        #[serde(default)]
        attesting_quorum: u32,
        /// The governance descriptor of this transition (op, member, signatures), retained with the
        /// tuple so a newcomer's enclave can check it (it seals a set it did not see being formed only
        /// with it). `#[serde(default)]`: an older node's Seal carries none, and a join from it fails
        /// closed in the newcomer's enclave until the next change.
        #[serde(default)]
        desc_op: u8,
        #[serde(default)]
        desc_member_hex: String,
        #[serde(default)]
        descriptor_sigs_hex: String,
    },
    /// Apply `ecall_record_projection_confirmation` locally (the validated
    /// SignerListSet projection of the just-sealed epoch).
    Confirm {
        escrow_hex: String,
        signed_xrpl_tx_blob_hex: String,
        tx_hash_hex: String,
        ledger_index: u64,
    },
    /// #131 §6: apply the cosigned UNL POLICY update locally — the SAME sealed record on
    /// every node, which is the whole point.
    ///
    /// The driver used to POST the collected bundle to its OWN enclave only, so the
    /// operator had to re-run the entire ceremony once per node and each run pinned the
    /// anchor its own leader happened to read. That is observable on the live cluster:
    /// node-1 sits at `pinned_ledger_seq` 20591270 while nodes 2-3 sit at 20591293, three
    /// nodes disagreeing about the freshness anchor their SPV checks use. Riding the
    /// audited apply-broadcast instead makes the record identical cluster-wide and gives
    /// the driver per-node acks, so a node that did NOT apply is reported rather than
    /// silently skipped.
    UnlPolicy {
        escrow_hex: String,
        proposed_epoch: u64,
        prev_unl_hash_hex: String,
        pinned_ledger_seq: u64,
        quorum_num: u32,
        quorum_den: u32,
        quorum_bundle_hex: String,
        /// The owner's governance descriptor over this policy. Default empty so an older
        /// peer's relay still parses — and is then refused by the enclave.
        #[serde(default)]
        descriptor_sigs_hex: String,
    },
    /// β4 Thread A genesis (RESP-β4-threadA-impl.1 option 2): apply
    /// `ecall_bootstrap_from_quorum_attestation` locally — seal epoch 1 from the
    /// β1 quorum attestation, with NO pre-seal XRPL SignerListSet signature
    /// (which the retired bare oracle can no longer produce).
    ///
    /// One signer set travels: at genesis the ATTESTING set IS the AUTHORITY set
    /// (the founding members attest their own founding epoch — self-authorising,
    /// which is exactly 6(e)'s incoming-quorum strength, no more). The receiver
    /// passes it as both, so the wire cannot express a mismatch.
    Bootstrap {
        escrow_hex: String,
        epoch: u64,
        prev_epoch_hash_hex: String,
        signers: Vec<MembershipSignerWire>,
        quorum: u32,
        quorum_bundle_hex: String,
        /// The founding SET descriptor's governance signature(s): the enclave seals the founding set
        /// only with it. Missing on the wire = empty = the enclave refuses.
        #[serde(default)]
        descriptor_sigs_hex: String,
    },
    /// β4 Thread B: apply `ecall_govern_trusted_mrenclaves` locally — admit or
    /// veto a measurement on the allowlist. Same reason as the others ride the
    /// apply-broadcast: the enclave admin API is loopback-only (X-C1), so the
    /// driving node cannot POST govern to remote enclaves; it broadcasts the ONE
    /// operation and every node applies it to its OWN localhost enclave + acks.
    /// `repro_bundle_hex` is empty for a veto.
    GovernMrenclave {
        // NB: field is `op_code`, not `op` — the enum's serde tag is "op".
        op_code: u8,
        mrenclave_hex: String,
        escrow_hex: String,
        proposed_epoch: u64,
        prev_allowlist_hash_hex: String,
        quorum_bundle_hex: String,
        repro_bundle_hex: String,
        /// The governance-key descriptor signature(s). `serde(default)` so a node running
        /// the previous orchestrator still parses the message during a rolling deploy; an empty
        /// value reaches the enclave, which refuses it (the enclave is the gate, never the host).
        #[serde(default)]
        descriptor_sigs_hex: String,
    },
}

/// Decode exactly 20 hex bytes → `[u8; 20]`, or `None` on any malformed input.
fn decode_20(s: &str) -> Option<[u8; 20]> {
    let b = hex::decode(s).ok()?;
    (b.len() == 20).then(|| {
        let mut a = [0u8; 20];
        a.copy_from_slice(&b);
        a
    })
}

/// Decode exactly 32 hex bytes → `[u8; 32]`, or `None` on any malformed input.
fn decode_32(s: &str) -> Option<[u8; 32]> {
    let b = hex::decode(s).ok()?;
    (b.len() == 32).then(|| {
        let mut a = [0u8; 32];
        a.copy_from_slice(&b);
        a
    })
}

/// REQ-β3.2c-impl: pack a signer set into the orchestrator-internal wire the
/// retention row + `BootstrapMessage::Deliver` share — `count * 24` bytes, each
/// entry `account_id[20] || weight_be[4]`, hex. This form is INTERNAL to the
/// orchestrator: the enclave's `bootstrap-bundle-{export,import}` routes take a
/// JSON `[{account_id, weight}]` array, so the source/newcomer handlers convert
/// at the HTTP boundary and the endianness here is a free choice (big-endian for
/// readability). Entries that are not exactly 20 bytes (never produced by our
/// own `hex::encode` of an AccountID) are skipped; the count travels separately
/// so a reader can detect any packed/count mismatch.
pub(crate) fn pack_membership_signers(signers: &[MembershipSignerWire]) -> String {
    let mut out = Vec::with_capacity(signers.len() * 24);
    for s in signers {
        match hex::decode(&s.account_id_hex) {
            Ok(b) if b.len() == 20 => {
                out.extend_from_slice(&b);
                out.extend_from_slice(&s.weight.to_be_bytes());
            }
            _ => continue,
        }
    }
    hex::encode(out)
}

/// REQ-β3.2c-impl: inverse of [`pack_membership_signers`] — unpack the
/// orchestrator-internal `count * 24`-byte wire (`account_id[20] || weight_be[4]`,
/// hex) back into structured signer entries. The join-brain uses this to turn a
/// retained tuple / `Deliver`'s packed sets into the `[{account_id, weight}]` JSON
/// arrays the enclave's bootstrap-bundle routes expect. A trailing partial record
/// (never produced by [`pack_membership_signers`]) is ignored.
pub(crate) fn unpack_membership_signers(packed_hex: &str) -> Vec<MembershipSignerWire> {
    let bytes = match hex::decode(packed_hex) {
        Ok(b) => b,
        Err(_) => return Vec::new(),
    };
    bytes
        .chunks_exact(24)
        .map(|c| MembershipSignerWire {
            account_id_hex: hex::encode(&c[0..20]),
            weight: u32::from_be_bytes([c[20], c[21], c[22], c[23]]),
        })
        .collect()
}

/// Events broadcast by sequencer for validator PG replication.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StateEvent {
    Deposit {
        user_id: String,
        amount: String,
        tx_hash: String,
        ledger_index: u32,
    },
    Funding {
        rate_raw: i64,
        mark_raw: i64,
        index_raw: i64,
        timestamp: u64,
        payments: Vec<FundingPayment>,
        /// F-3-R: the funding interval the leader's enclave applied (attested XRPL-epoch seconds).
        /// A follower's enclave applies the SAME interval only if it matches its own funding clock.
        /// 0 from an older leader = nothing for a follower to apply.
        #[serde(default)]
        interval_start: u64,
    },
    Liquidation {
        position_id: u64,
        user_id: String,
        price: f64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FundingPayment {
    pub user_id: String,
    pub position_id: i64,
    pub side: String,
    pub payment: i64,
}

/// Outbound signing request from withdrawal module to P2P.
///
/// Carries the full unsigned tx (not a hash) — see `SigningMessage`
/// comment for the X-C1 rationale.
#[derive(Debug)]
pub struct SigningRelay {
    pub request_id: String,
    pub unsigned_tx: serde_json::Value,
    pub signer_account_id_hex: String,
    pub signer_xrpl_address: String,
    pub response_tx: tokio::sync::oneshot::Sender<SigningMessage>,
    /// β4 Thread A (AC-β4-A1): the β1 quorum bundle authorising this membership
    /// epoch. REQUIRED for a `SignerListSet` (the enclave's governance signing
    /// path verifies it against the retained outgoing set); `None` for a
    /// `Payment`, which the value path signs without one.
    pub quorum_bundle: Option<String>,
    /// NO-BLIND CO-SIGN: which user's balance this Payment spends, and how much (raw
    /// FP8). REQUIRED for a `Payment` — a peer that is not told cannot check, and a
    /// peer that cannot check must not sign. `None` for `SignerListSet`.
    pub withdrawal_user_id: Option<String>,
    pub withdrawal_amount_fp8: Option<String>,
    /// Scope C: the user's own authorisation of this Payment, carried verbatim to the peer's
    /// enclave, which verifies it and signs nothing without it. `None` for `SignerListSet`.
    pub withdrawal_auth: Option<crate::withdraw_auth::WithdrawAuth>,
}

/// What a co-signer needs in order to CHECK a Payment instead of merely signing it:
/// whose balance it spends, and how much. A struct rather than two loose parameters
/// because they are one fact — a caller that has the user but not the amount has nothing
/// checkable, and the pair travelling together is what the enclave binds to the blob.
#[derive(Debug, Clone, Copy)]
pub struct WithdrawalClaim<'a> {
    pub user_id: &'a str,
    /// Raw FP8 integer as a decimal string, never "1.0" — see SigningMessage::Request.
    pub amount_fp8: &'a str,
    /// The user's authorisation (scope C); the peer's enclave refuses a Payment without one.
    pub auth: Option<&'a crate::withdraw_auth::WithdrawAuth>,
}

/// REQ-8 PRG-2 part 3/4: outbound Path A delegation collection request.
///
/// Distinct from `SigningRelay` because delegation collection is
/// many-receivers (M-of-N operators reply concurrently), so the
/// response channel must be mpsc instead of oneshot. The
/// `LibP2PDelegationCollector` (in `path_a_delegation.rs`) constructs
/// one of these per migration ceremony, sends it down the
/// `set_path_a_delegation_channel` mpsc, and receives signed
/// delegation responses on `responses_tx` until either the timeout
/// expires or quorum is reached.
#[derive(Debug)]
pub struct PathADelegationRelay {
    /// Unique per-ceremony id; MUST start with `"pa-delegation-"`
    /// so the p2p response router knows to forward to this relay
    /// rather than the XRPL signing oneshot map.
    pub request_id: String,
    pub mrenclave_new: [u8; 32],
    pub ceremony_nonce: [u8; 32],
    /// Channel to receive `SigningMessage::Response` instances as
    /// peers reply. The collector closes the receive end when it has
    /// enough responses or the timeout fires.
    pub responses_tx: tokio::sync::mpsc::Sender<SigningMessage>,
}

/// β1 (perp β-retrofit) outbound membership-epoch collection request.
///
/// Same multi-receiver shape as `PathADelegationRelay` (M-of-N operators
/// reply concurrently → mpsc, not oneshot). The `MembershipBundleCollector`
/// (in `membership_coordinator.rs`) builds one per ceremony from a prepared
/// `MembershipEpochStatement`, sends it down `set_membership_epoch_channel`,
/// and receives signed responses on `responses_tx` until quorum or timeout.
#[derive(Debug)]
pub struct MembershipEpochRelay {
    /// Unique per-ceremony id; MUST start with `"beta1-membership-"` so the
    /// p2p response router forwards replies here, not to the XRPL oneshot map.
    pub request_id: String,
    pub escrow: [u8; 20],
    pub proposed_epoch: u64,
    pub prev_epoch_hash: [u8; 32],
    pub new_signers: Vec<crate::membership_canonical::SignerEntry>,
    pub new_quorum: u32,
    /// decision (b) — the operator-authorized transition descriptor each node's enclave validates
    /// before it will consent. `op` (1=ADD/2=REMOVE/3=SET), the member being added (32 bytes,
    /// all-zero for REMOVE/SET), and the concatenated 64-byte ed25519 descriptor signature(s).
    /// The orchestrator only CARRIES these — they are produced by the operator (sign-descriptor
    /// subcommand) and verified in-enclave against the baked governance key.
    pub op: u8,
    pub new_member_mrenclave: [u8; 32],
    pub descriptor_sigs: Vec<u8>,
    /// Channel to receive `SigningMessage::Response` instances as peers reply.
    pub responses_tx: tokio::sync::mpsc::Sender<SigningMessage>,
}

/// β4 Thread B — which message a `MrenclaveGovernanceRequest` asks the receiver
/// to sign. The two sign DIFFERENT preimages on different enclave routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MrenclaveSignKind {
    /// Sign {op, mrenclave, epoch, prev_allowlist_hash} — the cluster's
    /// authorisation of the allowlist operation.
    Governance,
    /// Sign the measurement alone — "I rebuilt this binary bit-identically".
    Repro,
}

/// β4 Thread B outbound governance/repro collection request. Same multi-receiver
/// shape as `MembershipEpochRelay`; the `LibP2PGovernanceBundleCollector` builds
/// one per operation, sends it down `set_mrenclave_governance_channel`, and
/// receives signed responses until quorum or timeout. `op`/`proposed_epoch`/
/// `prev_allowlist_hash` are unused for `kind == Repro`.
#[derive(Debug)]
pub struct MrenclaveGovernanceRelay {
    /// Unique id; MUST start with `"mrenclave-gov-"` so the response router
    /// forwards replies here, not to the XRPL oneshot map.
    pub request_id: String,
    pub kind: MrenclaveSignKind,
    pub mrenclave: [u8; 32],
    pub op: u8,
    pub proposed_epoch: u64,
    pub prev_allowlist_hash: [u8; 32],
    /// Channel to receive `SigningMessage::Response` instances as peers reply.
    pub responses_tx: tokio::sync::mpsc::Sender<SigningMessage>,
}

/// β3.2b outbound apply-broadcast. The membership-change driver builds one per
/// apply step (seal or confirm), sends it down `set_membership_apply_channel`;
/// the run-loop applies locally + broadcasts `MembershipApply` and forwards each
/// node's ack `Response` here until all expected nodes ack or the window closes.
#[derive(Debug)]
pub struct MembershipApplyRelay {
    /// Unique id; MUST start with `"beta-apply-"` so ack routing forwards here.
    pub request_id: String,
    pub payload: MembershipApplyPayload,
    /// Channel to receive per-node ack `Response`s.
    pub responses_tx: tokio::sync::mpsc::Sender<SigningMessage>,
}

/// #131 §6 outbound UNL-policy collection request.
#[derive(Debug)]
pub struct UnlPolicyRelay {
    /// Unique id; MUST start with `"unl-policy-"` so response routing forwards here.
    pub request_id: String,
    /// #225 E2: the log domain (see `SigningMessage::UnlPolicyRequest`).
    pub log_domain: bool,
    pub proposed_epoch: u64,
    pub prev_unl_hash: [u8; 32],
    pub pinned_ledger_seq: u64,
    pub quorum_num: u32,
    pub quorum_den: u32,
    pub responses_tx: tokio::sync::mpsc::Sender<SigningMessage>,
}

/// #131 sweep Finding 2 — outbound READ-ONLY UNL status query. No proposal, no
/// signature, nothing applied: it exists so the cluster's agreement (or lack of
/// it) can be observed instead of remembered.
#[derive(Debug)]
pub struct UnlStatusRelay {
    /// Unique id; the exact key responses are matched on.
    pub request_id: String,
    pub responses_tx: tokio::sync::mpsc::Sender<SigningMessage>,
}

/// #131 AC-BASE-2″ P2-c outbound SPV-baseline collection request. The ceremony driver
/// fetches ONE validator-quorum-attested proof blob, sends it down the SPV baseline
/// channel; the run-loop broadcasts `SpvBaselineRequest`, and each peer's enclave
/// SPV-verifies + cosigns the figure IT derives, forwarding each `Response` here until
/// quorum or timeout. Mirrors `ReservesBaselineRelay` but ships a proof, not a figure.
#[derive(Debug)]
pub struct SpvBaselineRelay {
    /// Unique id; MUST start with `"reserves-spv-"` so response routing forwards here.
    pub request_id: String,
    /// The full XSPV transport blob, lowercase hex.
    pub proof_blob_hex: String,
    /// The agreed operator-capital excluded set (20-byte AccountID hex). SAME set every
    /// cosigner + the applier use, or the bound excluded_senders_hash diverges.
    pub excluded_hex: Vec<String>,
    /// Channel to receive `SigningMessage::Response` instances as peers reply.
    pub responses_tx: tokio::sync::mpsc::Sender<SigningMessage>,
}

/// #131 AC-BASE-2″ P2-c outbound SPV-baseline APPLY-broadcast. The ceremony driver builds
/// one after it has assembled the 2-of-N bundle + diversity fingerprints, sends it down
/// `set_spv_baseline_apply_channel`; the run-loop applies locally + broadcasts
/// `SpvBaselineApply` and forwards each node's ack `Response` here until all expected nodes
/// ack or the window closes. Mirrors `MembershipApplyRelay` (seal the custody floor on EVERY
/// node, not just the leader).
#[derive(Debug)]
pub struct SpvBaselineApplyRelay {
    /// Unique id; MUST start with `"beta-apply-"` so ack routing forwards here.
    pub request_id: String,
    /// The full XSPV transport blob, lowercase hex (untrusted — re-verified in-enclave).
    pub proof_blob_hex: String,
    /// The assembled 2-of-N wire bundle, hex.
    pub bundle_hex: String,
    /// The diversity source fingerprints the sealed baseline marker records.
    pub fingerprints: Vec<String>,
    /// The agreed operator-capital excluded set (20-byte AccountID hex).
    pub excluded_hex: Vec<String>,
    /// Channel to receive per-node ack `Response`s.
    pub responses_tx: tokio::sync::mpsc::Sender<SigningMessage>,
}

/// Per-node cosigner config: the LOCAL escrow this node holds custody for, and this
/// node's OWN XRPL endpoint. `None` on a node = it never cosigns (fail-closed).
///
/// #131 R-1: this was the scalar baseline receiver's config; that ceremony is retired.
/// What still needs it is the §6 UNL-policy cosigner, which reads its OWN validated
/// ledger through `xrpl_endpoint` rather than taking the leader's proposed anchor on
/// trust (Q-UNL-4). The issuer and shard_id fields went with the retired hash.
#[derive(Debug, Clone)]
pub struct NodeCosignerConfig {
    /// Escrow classic r-address this node's enclave holds custody for (context for logs).
    pub escrow_r: String,
    /// This node's OWN XRPL JSON-RPC endpoint — MUST be distinct from peers' (the
    /// diversity that makes >=2 signatures >=2 independent observations, C-Q1.1).
    pub xrpl_endpoint: String,
}

/// Local signer credentials — used to handle incoming signing requests.
#[derive(Debug, Clone)]
pub struct LocalSigner {
    pub enclave_url: String,
    pub address: String,
    pub session_key: String,
    pub compressed_pubkey: String,
    pub xrpl_address: String,
}

/// Canonicalize a session key to bare lowercase hex (strip an optional `0x`).
/// GEN-3-R1 (RESP-β4-B-genesis-impl): the single normalization point. The enclave
/// has two decoders — `from_hex` (bare-only; the typed-sign routes, where a `0x`
/// mis-lengths the 32-byte key, fails `typed_sign_preamble`, and stalled genesis
/// with "refused (malformed set or invalid input)") and `hex_str_to_bytes`
/// (0x-tolerant; /pool/sign). Bare hex satisfies BOTH, so canonicalizing to bare
/// is always safe. Config / node-bootstrap op-JSON store session_key 0x-prefixed.
pub fn canonical_session_key(s: &str) -> &str {
    s.strip_prefix("0x").unwrap_or(s)
}

impl LocalSigner {
    /// The session key as bare hex for the enclave's typed-sign routes. Idempotent:
    /// `set_local_signer` already canonicalizes at the boundary, so this is a
    /// documenting accessor (defense in depth) over [`canonical_session_key`].
    pub fn session_key_hex(&self) -> &str {
        canonical_session_key(&self.session_key)
    }
}

// ── Path A: peer DCAP quote exchange ────────────────────────────

/// Path A peer attestation over the mesh (topic `peer_quote`).
///
/// Challenge-response (attestation freshness): a peer advertises its ECDH
/// pubkey with `Announce` every ~4 min (attest cache TTL is 5 min). Each
/// receiver asks its OWN enclave for a single-use nonce for that peer and
/// publishes `Challenge`; the challenged peer's enclave quotes over
/// (pubkey, shard, group, nonce) and the peer publishes `Response`; the
/// challenger passes it with the nonce to `/v1/pool/attest/verify-peer-quote`.
/// Success populates the local enclave's attest cache so v2 share
/// export/import for this peer succeeds. A quote is therefore only ever
/// accepted against a nonce the verifier chose after asking.
///
/// Compatibility: an enclave that predates challenge-response has no
/// challenge route; against it the receiver falls back to verifying the
/// quote carried in `Announce` (the legacy flow). A current enclave no
/// longer produces that quote, so its `Announce.quote` is empty. Nodes on
/// an older orchestrator ignore the `Challenge`/`Response` variants
/// (unknown `type`, dropped with a warning).
///
/// All hex is lowercase with no `0x` prefix.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PeerQuoteMessage {
    Announce {
        /// 33-byte compressed secp256k1 ECDH identity pubkey.
        peer_pubkey: String,
        /// Shard identity this quote binds to.
        shard_id: u32,
        /// 32-byte FROST group_id this quote binds to.
        group_id: String,
        /// Raw DCAP quote bytes of the legacy (nonce-less) identity quote, or
        /// empty when the sender's enclave makes only challenged quotes.
        #[serde(default)]
        quote: String,
        /// Announcement wall-clock (sender side). Used only for staleness
        /// log filtering; the enclave uses its own `now_ts` on verify.
        timestamp: u64,
        /// REQ-β3.2c-impl (X-β3.2c-7): the sender's CURRENT sealed membership
        /// epoch (0 if not yet bootstrapped). A joining newcomer records this for
        /// peers whose quote VERIFIES, and uses the max across verified peers as
        /// its independent "current epoch" reference to reject a stale bundle.
        /// Orchestrator-level plaintext claim (host untrusted) — safe under the
        /// max rule (see `bootstrap_join::ObservedPeerEpochs`). `#[serde(default)]`
        /// so an older node's Announce (no epoch) deserializes to 0.
        #[serde(default)]
        authority_epoch: u64,
    },
    /// A verifier asks `peer_pubkey` to quote over `nonce` (issued by the
    /// verifier's enclave for exactly that peer, single use).
    Challenge {
        /// The challenger's ECDH identity pubkey (the response is addressed to it).
        verifier_pubkey: String,
        /// The challenged peer's ECDH identity pubkey.
        peer_pubkey: String,
        shard_id: u32,
        group_id: String,
        /// 32-byte nonce.
        nonce: String,
    },
    /// The challenged peer's quote over (its pubkey, shard, group, nonce).
    Response {
        peer_pubkey: String,
        verifier_pubkey: String,
        shard_id: u32,
        group_id: String,
        nonce: String,
        /// Raw DCAP quote bytes.
        quote: String,
        /// As in `Announce`: recorded only once this quote verifies.
        #[serde(default)]
        authority_epoch: u64,
    },
    /// Signer-set member attestation (see `member_attest`). A node advertises
    /// the XRPL AccountID of its escrow signing key under `escrow`. A receiver
    /// whose enclave records attested members answers with `MemberChallenge`.
    MemberAnnounce {
        /// Escrow AccountID, 20-byte hex.
        escrow: String,
        /// The announcing node's signing AccountID, 20-byte hex.
        account_id: String,
        /// The announcing node's ECDH identity pubkey (33-byte compressed).
        peer_pubkey: String,
        shard_id: u32,
        group_id: String,
        /// Sender wall clock; for log filtering only.
        timestamp: u64,
    },
    /// A verifier asks the holder of `account_id` to quote over `nonce`
    /// (issued by the verifier's enclave for exactly `(escrow, account_id)`).
    MemberChallenge {
        verifier_pubkey: String,
        escrow: String,
        account_id: String,
        /// The challenged node's ECDH identity pubkey.
        peer_pubkey: String,
        shard_id: u32,
        group_id: String,
        /// 32-byte nonce.
        nonce: String,
    },
    /// The challenged node's member-id quote: its enclave states it holds the
    /// key of `account_id`, bound to its ECDH identity, `(shard_id, group_id)`
    /// and `nonce`.
    MemberResponse {
        verifier_pubkey: String,
        escrow: String,
        account_id: String,
        peer_pubkey: String,
        shard_id: u32,
        group_id: String,
        nonce: String,
        /// Raw DCAP quote bytes.
        quote: String,
    },
}

impl PeerQuoteMessage {
    /// Short label for logs.
    pub fn kind(&self) -> &'static str {
        match self {
            PeerQuoteMessage::Announce { .. } => "announce",
            PeerQuoteMessage::Challenge { .. } => "challenge",
            PeerQuoteMessage::Response { .. } => "response",
            PeerQuoteMessage::MemberAnnounce { .. } => "member_announce",
            PeerQuoteMessage::MemberChallenge { .. } => "member_challenge",
            PeerQuoteMessage::MemberResponse { .. } => "member_response",
        }
    }
}

// ── Path A: v2 FROST share transport ────────────────────────────

/// Path A targeted delivery of an ECDH+AES-GCM-sealed FROST share envelope.
/// The ciphertext is already AEAD-bound to `recipient_pubkey`; peers whose
/// local ECDH pubkey does not match drop the message silently, and matching
/// peers forward to the local enclave via
/// `POST /v1/pool/frost/share-import-v2`.
///
/// `recipient_pubkey` is a broadcast-filter hint only — security comes
/// from the AEAD + sender attest-cache check the enclave performs on import.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ShareEnvelopeV2Message {
    Deliver {
        /// 33-byte compressed ECDH pubkey of the intended recipient.
        recipient_pubkey: String,
        /// Shard this share belongs to.
        shard_id: u32,
        /// 32-byte FROST group_id.
        group_id: String,
        /// FROST signer_id the share corresponds to.
        signer_id: u32,
        /// Sealed envelope as returned by
        /// `POST /v1/pool/frost/share-export-v2`.
        envelope: ShareEnvelopeV2,
    },
}

/// β3.2c / #127 / X-β3.2-3: DCAP-authenticated new-node bootstrap over gossip.
/// A fresh node (no sealed membership) publishes `Request`; an in-sync source
/// node responds with `Deliver` — the current membership statement plus the
/// bootstrap bundle ECDH-sealed for the requester (wrapped by the source's
/// enclave via `bootstrap-bundle-export`, unwrapped + bootstrapped by the
/// newcomer's enclave via `bootstrap-bundle-import`). `recipient_pubkey` is a
/// broadcast-filter hint only; security comes from the AEAD + the sender/
/// recipient peer-attest-cache checks the enclaves enforce (A-PA-1 parity).
/// All hex is lowercase, no `0x` prefix.
// Deliver is intentionally much larger than Request (it carries the full
// membership statement + ECIES envelope). These are low-frequency gossip
// messages (a join happens rarely), so the size asymmetry is fine — boxing the
// variant would only add indirection to the wire type for no real benefit.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BootstrapMessage {
    Request {
        /// 33-byte compressed secp256k1 ECDH identity pubkey of the newcomer.
        requester_pubkey: String,
        shard_id: u32,
        /// 32-byte group_id hex.
        group_id: String,
    },
    Deliver {
        /// Broadcast filter: the newcomer's ECDH pubkey the envelope is sealed for.
        recipient_pubkey: String,
        shard_id: u32,
        group_id: String,
        // --- membership statement the newcomer bootstraps to (public) ---
        escrow_account_id: String,
        /// Packed authority signer entries (count * 24 bytes), hex.
        authority_signers: String,
        authority_signer_count: u32,
        authority_quorum: u32,
        authority_epoch: u64,
        confirmed_epoch: u64,
        prev_epoch_hash: String,
        attesting_signers: String,
        attesting_signer_count: u32,
        attesting_quorum: u32,
        /// The governance descriptor of `authority_epoch` (op, member hex, signatures hex).
        #[serde(default)]
        desc_op: u8,
        #[serde(default)]
        desc_member: String,
        #[serde(default)]
        descriptor_sigs: String,
        // --- ECDH-sealed bootstrap-bundle envelope ---
        ceremony_nonce: String,
        iv: String,
        ct: String,
        tag: String,
        sender_pk: String,
    },
}

/// DKG ceremony coordination messages, published on
/// `perp-dex/cluster/dkg-step` per `docs/multi-operator-architecture.md`
/// §3.1. Per Phase 2.1c-D — a leader-followers protocol that runs
/// entirely over libp2p.
///
/// Wire flow (happy path, 3 nodes, leader = node-0):
///   1. Leader publishes `Round1Start { ceremony_id, threshold, n,
///      pid_assignment[] }`. Each follower (and leader itself) calls
///      its local enclave `/v1/pool/dkg/round1-generate` with the
///      assigned pid, then publishes `Round1Done { ceremony_id, pid,
///      vss_commitment }`.
///   2. Once leader has N `Round1Done` (including its own), it stores
///      the `vss_commitment` per pid and publishes `Round15Start`.
///      Each follower exports a share-v2 envelope to every peer via
///      the existing `perp-dex/path-a/share-v2` topic, then publishes
///      `Round15Done { ceremony_id, pid }`.
///   3. After N `Round15Done`, leader publishes `Round2Start` carrying
///      the `pid → vss_commitment` map (so importers can verify each
///      incoming share). Followers wait until their share-v2 inbound
///      importer has imported N-1 shares and the local enclave's
///      `dkg_session.share_received[]` is full, then publish
///      `Round2Done { ceremony_id, pid }`.
///   4. After N `Round2Done`, leader publishes `FinalizeStart`. Each
///      follower calls `/v1/pool/dkg/finalize` and publishes
///      `FinalizeDone { ceremony_id, pid, group_pubkey }`. Leader
///      asserts byte-identical `group_pubkey` across all N.
///
/// `ceremony_id` is a 32-byte hex token chosen by the leader at start;
/// it dedupes if two ceremonies overlap and gives operators a handle
/// for log correlation. Followers ignore messages whose `ceremony_id`
/// is not the one they are currently processing.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum DkgStepMessage {
    /// Leader → all
    Round1Start {
        ceremony_id: String,
        threshold: u32,
        n_participants: u32,
        /// Map of `xrpl_address` (from on-chain SignerList) → pid.
        /// Each follower looks up its own xrpl_address (from
        /// `local_signer.xrpl_address`) here.
        pid_assignment: Vec<(String, u32)>,
    },
    /// Each → all (broadcast)
    Round1Done {
        ceremony_id: String,
        pid: u32,
        /// Hex-encoded VSS commitment from `/v1/pool/dkg/round1-generate`.
        vss_commitment: String,
    },
    /// Leader → all
    Round15Start { ceremony_id: String },
    /// Each → all
    Round15Done { ceremony_id: String, pid: u32 },
    /// Leader → all
    Round2Start {
        ceremony_id: String,
        /// Per-pid VSS commitment so each follower can pass it to the
        /// enclave's `/v1/pool/dkg/round2-import-share-v2` for verify.
        vss_commitments: Vec<(u32, String)>,
    },
    /// Each → all
    Round2Done { ceremony_id: String, pid: u32 },
    /// Leader → all
    FinalizeStart { ceremony_id: String },
    /// Each → all (final ack carrying the produced group_pubkey)
    FinalizeDone {
        ceremony_id: String,
        pid: u32,
        /// 32-byte BIP340 x-only group public key, hex no `0x`.
        group_pubkey: String,
    },
    /// Either side → abort the ceremony with a reason. Receivers stop
    /// processing for this ceremony_id and free resources.
    Abort {
        ceremony_id: String,
        pid: u32,
        reason: String,
    },
}

// ── Network behaviour ───────────────────────────────────────────

// Topic SUFFIXES. Every gossip topic is namespaced by the cluster (its escrow r-address) via
// [`cluster_topic`], so two clusters that share hosts (testnet + mainnet-sandbox on the same VMs, a
// rehearsal cluster beside the live one) cannot exchange a single message even when mis-peered: the
// separation is a property of the code, not of every operator's `--p2p-peers` list being right.
const ORDERS_TOPIC: &str = "orders";
const ELECTION_TOPIC: &str = "election";
const SIGNING_TOPIC: &str = "signing";
const EVENTS_TOPIC: &str = "events";
const PEER_QUOTE_TOPIC: &str = "path-a/peer-quote";
const SHARE_V2_TOPIC: &str = "path-a/share-v2";
const BOOTSTRAP_TOPIC: &str = "path-a/bootstrap";
const DKG_STEP_TOPIC: &str = "cluster/dkg-step";
/// Replicated log: record announcements (headers only; bodies move by request-response).
const LOG_TOPIC: &str = "log";

/// The gossipsub message id: the data's hash, and on the log topics also its source (see the call site).
fn gossipsub_message_id(
    message: &gossipsub::Message,
    author_bound: &[gossipsub::TopicHash],
) -> gossipsub::MessageId {
    let mut hasher = DefaultHasher::new();
    if author_bound.contains(&message.topic) {
        message.source.hash(&mut hasher);
    }
    message.data.hash(&mut hasher);
    gossipsub::MessageId::from(hasher.finish().to_string())
}
/// Replicated log: APPLIED signature shares.
const LOG_CERT_TOPIC: &str = "log-cert";

/// One log fetch may take at most this long before it counts as a failed attempt.
const LOG_FETCH_TIMEOUT: Duration = Duration::from_secs(10);
/// Concurrent log fetch streams per connection.
const LOG_FETCH_MAX_STREAMS: usize = 16;
/// D11.3 head reports in flight (inbound waiting on the enclave, per direction): a rejoin needs n − 1.
const LOG_HEAD_REPORT_MAX_STREAMS: usize = 8;
/// NACK requests in flight (inbound waiting on the enclave, per direction): a holder asks n − 1.
const LOG_NACK_MAX_STREAMS: usize = 4;
/// O-c state transfer: one request may take this long (an export runs the receiver's quote through QvE
/// and encodes the view; a chunk is up to 1 MiB).
const LOG_XFER_TIMEOUT: Duration = Duration::from_secs(60);
/// O-c transfer requests in flight per direction (the sender's enclave holds ONE export at a time).
const LOG_XFER_MAX_STREAMS: usize = 4;

/// Every topic suffix this node subscribes to. One list, so a new topic can't be added without
/// going through the namespace (the isolation test iterates it).
const ALL_TOPIC_SUFFIXES: [&str; 10] = [
    ORDERS_TOPIC,
    ELECTION_TOPIC,
    SIGNING_TOPIC,
    EVENTS_TOPIC,
    PEER_QUOTE_TOPIC,
    SHARE_V2_TOPIC,
    BOOTSTRAP_TOPIC,
    DKG_STEP_TOPIC,
    LOG_TOPIC,
    LOG_CERT_TOPIC,
];

/// A message is from a member only if its signed AUTHOR is a member — gossipsub forwards messages on
/// its own, so a member relaying an outsider's message must not admit it — and the relay is one too.
pub fn member_allowed(members: &HashSet<PeerId>, relay: &PeerId, author: Option<&PeerId>) -> bool {
    members.contains(relay) && author.is_some_and(|a| members.contains(a))
}

/// Parse `--member-peers`: comma-separated libp2p peer ids. Any malformed id is an error, never skipped.
pub fn parse_member_peers(s: &str) -> Result<Vec<PeerId>> {
    let mut out = Vec::new();
    for p in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let id: PeerId = p
            .parse()
            .map_err(|e| anyhow::anyhow!("bad member peer id {p:?}: {e}"))?;
        if !out.contains(&id) {
            out.push(id);
        }
    }
    Ok(out)
}

/// The full gossip topic name for `suffix` in cluster `cluster_ns`.
pub fn cluster_topic(cluster_ns: &str, suffix: &str) -> String {
    format!("perp-dex/{cluster_ns}/{suffix}")
}

/// Is a peer that identified with `theirs` a member of the cluster whose protocol is `ours`?
/// Exact match: a different namespace, a pre-namespace build (`/perp-dex/0.1.0`), or anything
/// else is another cluster.
pub fn peer_in_cluster(ours: &str, theirs: &str) -> bool {
    ours == theirs
}

/// The libp2p identify protocol string, carrying the cluster namespace so a peer from another
/// cluster is recognised (and refused) at the PEER layer, not only by topic mismatch.
pub fn cluster_identify_protocol(cluster_ns: &str) -> String {
    format!("/perp-dex/0.1.0/{cluster_ns}")
}

/// The cluster namespace must be non-empty and made only of characters that cannot alter the
/// topic/protocol structure (an XRPL r-address is base58: alphanumeric).
fn validate_cluster_ns(cluster_ns: &str) -> Result<()> {
    if cluster_ns.is_empty() || !cluster_ns.chars().all(|c| c.is_ascii_alphanumeric()) {
        anyhow::bail!("invalid p2p cluster namespace {cluster_ns:?}: must be a non-empty alphanumeric id (the escrow r-address)");
    }
    Ok(())
}

#[derive(NetworkBehaviour)]
struct PerpBehaviour {
    gossipsub: gossipsub::Behaviour,
    identify: identify::Behaviour,
    log_fetch: request_response::Behaviour<crate::log_transport::LogFetchCodec>,
    log_head_report: request_response::Behaviour<crate::log_transport::HeadReportCodec>,
    log_nack: request_response::Behaviour<crate::log_transport::NackCodec>,
    log_xfer: request_response::Behaviour<crate::log_xfer::XferCodec>,
}

// ── P2P Node ────────────────────────────────────────────────────

/// The `/p2p/<id>` component of a dial address, if it names one.
fn peer_id_of(a: &Multiaddr) -> Option<PeerId> {
    a.iter().find_map(|p| match p {
        libp2p::multiaddr::Protocol::P2p(id) => Some(id),
        _ => None,
    })
}

pub struct P2PNode {
    swarm: Swarm<PerpBehaviour>,
    orders_topic: gossipsub::IdentTopic,
    election_topic: gossipsub::IdentTopic,
    signing_topic: gossipsub::IdentTopic,
    events_topic: gossipsub::IdentTopic,
    peer_quote_topic: gossipsub::IdentTopic,
    share_v2_topic: gossipsub::IdentTopic,
    bootstrap_topic: gossipsub::IdentTopic,
    /// Phase 2.1c-D: DKG ceremony coordination (leader-driven, libp2p).
    dkg_step_topic: gossipsub::IdentTopic,
    /// Channel to send received batches to the orchestrator (validator), paired with the
    /// AUTHENTICATED gossip publisher identity (message.source as a PeerId string, or None if
    /// unsigned) so the validator can bind the batch origin to the elected leader (O-H3).
    batch_tx: mpsc::Sender<(OrderBatch, Option<String>)>,
    /// Channel to receive batches to publish (sequencer).
    publish_rx: Option<mpsc::Receiver<OrderBatch>>,
    /// Election messages received from gossipsub → forwarded to election module.
    election_inbound_tx: mpsc::Sender<ElectionMessage>,
    /// Election messages to publish via gossipsub.
    election_outbound_rx: Option<mpsc::Receiver<ElectionMessage>>,
    /// Outbound signing requests from withdrawal module.
    signing_request_rx: Option<mpsc::Receiver<SigningRelay>>,
    /// In-flight signing requests waiting for P2P responses.
    pending_signing: HashMap<String, tokio::sync::oneshot::Sender<SigningMessage>>,
    /// REQ-8 PRG-2 part 3/4: outbound Path A delegation collection
    /// requests from the migration ceremony driver.
    path_a_delegation_rx: Option<mpsc::Receiver<PathADelegationRelay>>,
    /// In-flight Path A delegation requests; mpsc per-request because
    /// many peers reply concurrently (M-of-N quorum collection).
    pending_path_a_delegation: HashMap<String, tokio::sync::mpsc::Sender<SigningMessage>>,
    /// β1: outbound membership-epoch collection requests from the ceremony
    /// driver (`MembershipBundleCollector`).
    membership_epoch_rx: Option<mpsc::Receiver<MembershipEpochRelay>>,
    /// In-flight β1 membership-epoch requests; mpsc per-request (M-of-N
    /// operators reply concurrently), mirroring `pending_path_a_delegation`.
    pending_membership_epoch: HashMap<String, tokio::sync::mpsc::Sender<SigningMessage>>,
    // β4 Thread B — governed MRENCLAVE allowlist collection
    mrenclave_governance_rx: Option<mpsc::Receiver<MrenclaveGovernanceRelay>>,
    pending_mrenclave_governance: HashMap<String, tokio::sync::mpsc::Sender<SigningMessage>>,
    /// The local operator's approvals for peers' delegation / governance / repro signing requests,
    /// and where approved held requests arrive for signing. Unset: those requests are not signed.
    signing_approvals: Option<Arc<crate::signing_approvals::SigningApprovals>>,
    approved_signing_rx: Option<mpsc::Receiver<crate::signing_approvals::ParkedRequest>>,
    // #131 AC-BASE — one-time custody-baseline collection (mirrors β4 Thread B)
    // #131 AC-BASE-2″ P2-c — SPV custody-baseline collection (mirrors AC-BASE but ships a
    // validator-quorum-attested proof instead of a host figure)
    spv_baseline_rx: Option<mpsc::Receiver<SpvBaselineRelay>>,
    pending_spv_baseline: HashMap<String, tokio::sync::mpsc::Sender<SigningMessage>>,
    // #131 AC-BASE-2″ P2-c — SPV baseline APPLY-broadcast (mirrors membership_apply but
    // seals the custody floor on EVERY node's loopback enclave, not just the leader's)
    spv_baseline_apply_rx: Option<mpsc::Receiver<SpvBaselineApplyRelay>>,
    pending_spv_baseline_apply: HashMap<String, tokio::sync::mpsc::Sender<SigningMessage>>,
    // #131 §6 — UNL policy governance (quorum + freshness anchor)
    unl_policy_rx: Option<mpsc::Receiver<UnlPolicyRelay>>,
    pending_unl_policy: HashMap<String, tokio::sync::mpsc::Sender<SigningMessage>>,
    // #131 sweep Finding 2 — read-only cluster UNL status query
    unl_status_rx: Option<mpsc::Receiver<UnlStatusRelay>>,
    pending_unl_status: HashMap<String, tokio::sync::mpsc::Sender<SigningMessage>>,
    /// β3.2b: outbound apply-broadcast requests (seal / confirm) from the
    /// membership-change driver — each node applies to its loopback enclave.
    membership_apply_rx: Option<mpsc::Receiver<MembershipApplyRelay>>,
    /// In-flight β3.2b apply broadcasts; mpsc per-request (every node acks).
    pending_membership_apply: HashMap<String, tokio::sync::mpsc::Sender<SigningMessage>>,
    /// Channel for outbound state events (sequencer publishes).
    events_publish_rx: Option<mpsc::Receiver<StateEvent>>,
    /// Channel for received state events (validator consumes).
    events_inbound_tx: Option<mpsc::Sender<StateEvent>>,
    /// Path A: outbound peer-quote announcements (published by local periodic task).
    peer_quote_publish_rx: Option<mpsc::Receiver<PeerQuoteMessage>>,
    /// Path A: received peer-quote announcements forwarded to verifier task.
    peer_quote_inbound_tx: Option<mpsc::Sender<PeerQuoteMessage>>,
    /// Path A: outbound v2 share envelopes (published by share-export task).
    share_v2_publish_rx: Option<mpsc::Receiver<ShareEnvelopeV2Message>>,
    /// β3.2c: outbound bootstrap Request/Deliver (published by the join task).
    bootstrap_publish_rx: Option<mpsc::Receiver<BootstrapMessage>>,
    /// Path A: received share envelopes forwarded to import task
    /// (only messages matching `local_ecdh_pubkey` are delivered — hint-only).
    share_v2_inbound_tx: Option<mpsc::Sender<ShareEnvelopeV2Message>>,
    /// β3.2c: received bootstrap Request/Deliver forwarded to the join task.
    bootstrap_inbound_tx: Option<mpsc::Sender<BootstrapMessage>>,
    /// REQ-β3.2c-impl (D-1 PERSIST): optional DB handle to retain the current
    /// membership tuple at each successful Seal/Bootstrap apply, so any in-sync
    /// node — including one restarted after the change — can serve a joining
    /// newcomer. `None` disables retention (pg is optional; never blocks a seal).
    db: Option<crate::db::Db>,
    /// Phase 2.1c-D: outbound DKG ceremony coordination messages
    /// (published by leader admin route + each follower's step handler).
    dkg_step_publish_rx: Option<mpsc::Receiver<DkgStepMessage>>,
    /// Phase 2.1c-D: received DKG ceremony coordination messages
    /// forwarded to the local follower step handler.
    dkg_step_inbound_tx: Option<mpsc::Sender<DkgStepMessage>>,
    /// Path A: local ECDH pubkey hex (33B lowercase) used as the recipient
    /// filter on the v2 share topic. `None` = forward every received message.
    local_ecdh_pubkey: Option<String>,
    /// Local signer credentials for handling incoming signing requests.
    local_signer: Option<LocalSigner>,
    /// #131 AC-BASE: this node's baseline receiver config (local escrow/issuer + its
    /// OWN distinct XRPL endpoint). `None` = never co-sign a baseline (fail-closed).
    reserves_baseline_config: Option<NodeCosignerConfig>,
    /// X-C1: escrow r-address that the local enclave is allowed to sign
    /// withdrawals *from*. Incoming signing requests whose `unsigned_tx.Account`
    /// doesn't match are rejected. `None` = fail-closed (reject every
    /// signing request) so a misconfigured node can never be used as a
    /// blind signing oracle.
    escrow_xrpl_address: Option<String>,
    /// X-C1: optional allowlist of peers that may publish signing
    /// requests. If `Some`, incoming requests from peers outside the set
    /// are dropped. If `None`, all peers are accepted (dev/test only).
    member_peers: Option<HashSet<PeerId>>,
    /// Peers dialled at start (`--p2p-peers`) with their peer id. A dial made before the peer listens, or a
    /// connection that later drops, is retried on the 5 s housekeeping tick while it is not connected:
    /// libp2p does not redial on its own, and a member left unconnected starves quorum rounds (rejoin).
    redial: Vec<(PeerId, Multiaddr)>,
    /// Replicated log transport, off until [`P2PNode::enable_log_transport`]: the store directory
    /// served to member peers, where inbound log messages go, what to publish/fetch, and the fetches
    /// in flight.
    log_store_dir: Option<std::path::PathBuf>,
    log_inbound_tx: Option<mpsc::Sender<crate::log_transport::LogInbound>>,
    /// 10d-1c: election messages go straight to the election task, never through the log loop.
    log_election_tx: Option<mpsc::Sender<(PeerId, crate::log_election::Msg)>>,
    /// Where dropped log/election messages are counted (the node's log status).
    log_health: Option<Arc<crate::log_node::LogHealth>>,
    log_outbound_rx: Option<mpsc::Receiver<crate::log_transport::LogOutbound>>,
    log_fetches: HashMap<
        request_response::OutboundRequestId,
        tokio::sync::oneshot::Sender<anyhow::Result<crate::log_transport::FetchResponse>>,
    >,
    /// D11.3 rejoin: head-report requests this node sent, and the task that answers members' requests
    /// by asking this node's enclave (off until [`P2PNode::enable_head_reports`]). An inbound request's
    /// response channel waits in `head_report_pending` until that task answers through
    /// `head_report_done`.
    log_head_reports: HashMap<
        request_response::OutboundRequestId,
        tokio::sync::oneshot::Sender<anyhow::Result<crate::log_transport::HeadReportResponse>>,
    >,
    head_report_ask_tx: Option<mpsc::Sender<crate::log_transport::HeadReportAsk>>,
    head_report_pending:
        HashMap<u64, request_response::ResponseChannel<crate::log_transport::HeadReportResponse>>,
    head_report_next: u64,
    head_report_done_tx: mpsc::Sender<(u64, crate::log_transport::HeadReportResponse)>,
    head_report_done_rx: Option<mpsc::Receiver<(u64, crate::log_transport::HeadReportResponse)>>,
    /// NACK requests, the same shape as head reports: requests this node sent, and the task that
    /// answers members' requests from this node's enclave (off until [`P2PNode::enable_nack_serve`]).
    log_nacks: HashMap<
        request_response::OutboundRequestId,
        tokio::sync::oneshot::Sender<anyhow::Result<crate::log_transport::NackResponse>>,
    >,
    nack_ask_tx: Option<mpsc::Sender<crate::log_transport::NackAsk>>,
    nack_pending:
        HashMap<u64, request_response::ResponseChannel<crate::log_transport::NackResponse>>,
    nack_next: u64,
    nack_done_tx: mpsc::Sender<(u64, crate::log_transport::NackResponse)>,
    nack_done_rx: Option<mpsc::Receiver<(u64, crate::log_transport::NackResponse)>>,
    /// O-c state transfer, the same shape as head reports: requests this node sent, and the task that
    /// serves members' requests from this node's enclave (off until [`P2PNode::enable_xfer_serve`]).
    log_xfers: HashMap<
        request_response::OutboundRequestId,
        tokio::sync::oneshot::Sender<anyhow::Result<crate::log_xfer::XferResponse>>,
    >,
    xfer_ask_tx: Option<mpsc::Sender<crate::log_xfer::XferAsk>>,
    xfer_pending: HashMap<u64, request_response::ResponseChannel<crate::log_xfer::XferResponse>>,
    xfer_next: u64,
    xfer_done_tx: mpsc::Sender<(u64, crate::log_xfer::XferResponse)>,
    xfer_done_rx: Option<mpsc::Receiver<(u64, crate::log_xfer::XferResponse)>>,
    log_topic: gossipsub::IdentTopic,
    log_cert_topic: gossipsub::IdentTopic,
    /// This cluster's identify protocol ([`cluster_identify_protocol`]). A peer that identifies
    /// with anything else belongs to another cluster: it is never added as a gossip peer, it is
    /// blacklisted in gossipsub, and its connection is closed.
    identify_protocol: String,
    /// X-C1: replay guard for signing requests. Maps `request_id` →
    /// first-seen timestamp; entries older than the TTL are cleaned on
    /// insertion.
    recent_signing_requests: HashMap<String, Instant>,
    /// X-C1: per-peer rate limiter on inbound signing requests.
    signing_request_rate: HashMap<PeerId, VecDeque<Instant>>,
    /// F-5-P2P-M1 (perp RESP-5): replay guard for DKG-step messages.
    /// Keyed on `(ceremony_id, type_tag, optional pid)` → first-seen
    /// timestamp. Bounds: an attacker who compromises one operator host
    /// can replay a captured DkgStepMessage from a prior ceremony. Without
    /// the guard they could re-trigger expensive enclave work on every
    /// follower; with the guard the replay is dropped at the dispatch
    /// layer before reaching `run_follower`.
    recent_dkg_step_keys: HashMap<String, Instant>,
    /// F-5-P2P-M1 (perp RESP-5): per-peer rate limiter for DKG-step
    /// messages. Same shape as signing_request_rate; protects against
    /// a single peer flooding the topic.
    dkg_step_rate: HashMap<PeerId, VecDeque<Instant>>,
    /// F-5-P2P-L3 (perp RESP-5): replay guard for share-v2 envelope
    /// deliveries. Keyed on (group_id, signer_id, ceremony_nonce-prefix).
    recent_share_v2_keys: HashMap<String, Instant>,
    /// F-5-P2P-L3 (perp RESP-5): per-peer rate limiter for share-v2.
    share_v2_rate: HashMap<PeerId, VecDeque<Instant>>,
    /// Our peer ID.
    pub peer_id: PeerId,
    /// Shared counter of connected peers (read by health endpoint).
    peer_count: Arc<std::sync::atomic::AtomicU32>,
}

/// X-C1 tunables. Kept module-local rather than wired as CLI flags — if
/// an operator's traffic shape changes we adjust here + redeploy.
const SIGNING_REPLAY_TTL: Duration = Duration::from_secs(10 * 60);
const SIGNING_RATE_WINDOW: Duration = Duration::from_secs(60);
const SIGNING_RATE_MAX_PER_WINDOW: usize = 30;

/// F-5-P2P-M1 / F-5-P2P-L3 tunables (perp RESP-5). DKG and share-v2
/// traffic is naturally bursty (one ceremony = one wave of messages,
/// then quiet) — so the replay TTL is longer than a typical ceremony
/// (which completes in 6-30 seconds) and the rate limit is generous
/// enough not to block legitimate ceremony traffic.
const DKG_STEP_REPLAY_TTL: Duration = Duration::from_secs(30 * 60);
const DKG_STEP_RATE_WINDOW: Duration = Duration::from_secs(60);
const DKG_STEP_RATE_MAX_PER_WINDOW: usize = 60;
const SHARE_V2_REPLAY_TTL: Duration = Duration::from_secs(30 * 60);
const SHARE_V2_RATE_WINDOW: Duration = Duration::from_secs(60);
const SHARE_V2_RATE_MAX_PER_WINDOW: usize = 60;

impl P2PNode {
    /// Create a new P2P node with the given libp2p identity.
    ///
    /// `listen_addr`: e.g., "/ip4/0.0.0.0/tcp/4001"
    /// `keypair`:     persistent identity (use [`load_or_create_identity`])
    pub async fn new(
        listen_addr: &str,
        cluster_ns: &str,
        keypair: Keypair,
        batch_tx: mpsc::Sender<(OrderBatch, Option<String>)>,
        election_inbound_tx: mpsc::Sender<ElectionMessage>,
        peer_count: Arc<std::sync::atomic::AtomicU32>,
    ) -> Result<Self> {
        validate_cluster_ns(cluster_ns)?;
        let identify_protocol = cluster_identify_protocol(cluster_ns);
        // One line an operator can check after start: which cluster this node gossips in.
        info!(
            cluster = cluster_ns,
            identify = %identify_protocol,
            topics = ?ALL_TOPIC_SUFFIXES
                .iter()
                .map(|t| cluster_topic(cluster_ns, t))
                .collect::<Vec<_>>(),
            "p2p cluster namespace"
        );
        let identify_protocol_for_behaviour = identify_protocol.clone();
        let log_fetch_protocol = crate::log_transport::fetch_protocol(cluster_ns)?;
        let head_report_protocol = crate::log_transport::head_report_protocol(cluster_ns)?;
        let (head_report_done_tx, head_report_done_rx) = mpsc::channel(LOG_HEAD_REPORT_MAX_STREAMS);
        let nack_protocol = crate::log_transport::nack_protocol(cluster_ns)?;
        let (nack_done_tx, nack_done_rx) = mpsc::channel(LOG_NACK_MAX_STREAMS);
        let xfer_protocol = crate::log_xfer::protocol(cluster_ns)?;
        let (xfer_done_tx, xfer_done_rx) = mpsc::channel(LOG_XFER_MAX_STREAMS);
        let swarm = SwarmBuilder::with_existing_identity(keypair)
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                noise::Config::new,
                yamux::Config::default,
            )?
            .with_behaviour(|key| {
                // Gossipsub config
                // Content-addressed ids dedupe a relayed message by its bytes. On the log topics the
                // AUTHOR is part of what a message means: two members that report the same view at a
                // seq send identical bytes, and a content id dropped the second as a duplicate of the
                // first, so the C1 ViewBook never saw a majority and the leader held forever. Log-topic
                // ids therefore hash (source, data); a message is still deduped per author.
                let log_topics = [
                    gossipsub::IdentTopic::new(cluster_topic(cluster_ns, LOG_TOPIC)).hash(),
                    gossipsub::IdentTopic::new(cluster_topic(cluster_ns, LOG_CERT_TOPIC)).hash(),
                ];
                let message_id_fn =
                    move |message: &gossipsub::Message| gossipsub_message_id(message, &log_topics);

                let gossipsub_config = gossipsub::ConfigBuilder::default()
                    .heartbeat_interval(Duration::from_secs(5))
                    .validation_mode(gossipsub::ValidationMode::Strict)
                    .message_id_fn(message_id_fn)
                    .build()
                    .expect("valid gossipsub config");

                let gossipsub = gossipsub::Behaviour::new(
                    gossipsub::MessageAuthenticity::Signed(key.clone()),
                    gossipsub_config,
                )
                .expect("valid gossipsub behaviour");

                let identify = identify::Behaviour::new(identify::Config::new(
                    identify_protocol_for_behaviour,
                    key.public(),
                ));

                // Log fetch: bounded per request (the codec), per peer (concurrent streams) and in time.
                let log_fetch = request_response::Behaviour::with_codec(
                    crate::log_transport::LogFetchCodec,
                    [(log_fetch_protocol, request_response::ProtocolSupport::Full)],
                    request_response::Config::default()
                        .with_request_timeout(LOG_FETCH_TIMEOUT)
                        .with_max_concurrent_streams(LOG_FETCH_MAX_STREAMS),
                );

                // D11.3 head reports: one 32-byte request, one bounded answer, members only.
                let log_head_report = request_response::Behaviour::with_codec(
                    crate::log_transport::HeadReportCodec,
                    [(
                        head_report_protocol,
                        request_response::ProtocolSupport::Full,
                    )],
                    request_response::Config::default()
                        .with_request_timeout(LOG_FETCH_TIMEOUT)
                        .with_max_concurrent_streams(LOG_HEAD_REPORT_MAX_STREAMS),
                );

                // NACKs: one bounded request (a batch and its signature), one bounded answer,
                // members only.
                let log_nack = request_response::Behaviour::with_codec(
                    crate::log_transport::NackCodec,
                    [(nack_protocol, request_response::ProtocolSupport::Full)],
                    request_response::Config::default()
                        .with_request_timeout(LOG_FETCH_TIMEOUT)
                        .with_max_concurrent_streams(LOG_NACK_MAX_STREAMS),
                );

                // O-c state transfer: bounded requests and responses (the codec), members only.
                let log_xfer = request_response::Behaviour::with_codec(
                    crate::log_xfer::XferCodec,
                    [(xfer_protocol, request_response::ProtocolSupport::Full)],
                    request_response::Config::default()
                        .with_request_timeout(LOG_XFER_TIMEOUT)
                        .with_max_concurrent_streams(LOG_XFER_MAX_STREAMS),
                );

                PerpBehaviour {
                    gossipsub,
                    identify,
                    log_fetch,
                    log_head_report,
                    log_nack,
                    log_xfer,
                }
            })?
            .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
            .build();

        let peer_id = *swarm.local_peer_id();
        let orders_topic = gossipsub::IdentTopic::new(cluster_topic(cluster_ns, ORDERS_TOPIC));
        let election_topic = gossipsub::IdentTopic::new(cluster_topic(cluster_ns, ELECTION_TOPIC));
        let signing_topic = gossipsub::IdentTopic::new(cluster_topic(cluster_ns, SIGNING_TOPIC));
        let events_topic = gossipsub::IdentTopic::new(cluster_topic(cluster_ns, EVENTS_TOPIC));
        let peer_quote_topic =
            gossipsub::IdentTopic::new(cluster_topic(cluster_ns, PEER_QUOTE_TOPIC));
        let share_v2_topic = gossipsub::IdentTopic::new(cluster_topic(cluster_ns, SHARE_V2_TOPIC));
        let bootstrap_topic =
            gossipsub::IdentTopic::new(cluster_topic(cluster_ns, BOOTSTRAP_TOPIC));
        let dkg_step_topic = gossipsub::IdentTopic::new(cluster_topic(cluster_ns, DKG_STEP_TOPIC));
        let log_topic = gossipsub::IdentTopic::new(cluster_topic(cluster_ns, LOG_TOPIC));
        let log_cert_topic = gossipsub::IdentTopic::new(cluster_topic(cluster_ns, LOG_CERT_TOPIC));

        let mut node = P2PNode {
            swarm,
            orders_topic,
            election_topic,
            signing_topic,
            events_topic,
            peer_quote_topic,
            share_v2_topic,
            bootstrap_topic,
            dkg_step_topic,
            batch_tx,
            publish_rx: None,
            election_inbound_tx,
            election_outbound_rx: None,
            signing_request_rx: None,
            pending_signing: HashMap::new(),
            path_a_delegation_rx: None,
            pending_path_a_delegation: HashMap::new(),
            membership_epoch_rx: None,
            pending_membership_epoch: HashMap::new(),
            mrenclave_governance_rx: None,
            pending_mrenclave_governance: HashMap::new(),
            signing_approvals: None,
            approved_signing_rx: None,
            spv_baseline_rx: None,
            pending_spv_baseline: HashMap::new(),
            spv_baseline_apply_rx: None,
            pending_spv_baseline_apply: HashMap::new(),
            unl_policy_rx: None,
            pending_unl_policy: HashMap::new(),
            unl_status_rx: None,
            pending_unl_status: HashMap::new(),
            membership_apply_rx: None,
            pending_membership_apply: HashMap::new(),
            events_publish_rx: None,
            events_inbound_tx: None,
            peer_quote_publish_rx: None,
            peer_quote_inbound_tx: None,
            share_v2_publish_rx: None,
            share_v2_inbound_tx: None,
            bootstrap_publish_rx: None,
            bootstrap_inbound_tx: None,
            db: None,
            dkg_step_publish_rx: None,
            dkg_step_inbound_tx: None,
            local_ecdh_pubkey: None,
            local_signer: None,
            reserves_baseline_config: None,
            escrow_xrpl_address: None,
            member_peers: None,
            redial: Vec::new(),
            log_store_dir: None,
            log_inbound_tx: None,
            log_election_tx: None,
            log_health: None,
            log_outbound_rx: None,
            log_fetches: HashMap::new(),
            log_head_reports: HashMap::new(),
            head_report_ask_tx: None,
            head_report_pending: HashMap::new(),
            head_report_next: 0,
            head_report_done_tx,
            head_report_done_rx: Some(head_report_done_rx),
            log_nacks: HashMap::new(),
            nack_ask_tx: None,
            nack_pending: HashMap::new(),
            nack_next: 0,
            nack_done_tx,
            nack_done_rx: Some(nack_done_rx),
            log_xfers: HashMap::new(),
            xfer_ask_tx: None,
            xfer_pending: HashMap::new(),
            xfer_next: 0,
            xfer_done_tx,
            xfer_done_rx: Some(xfer_done_rx),
            log_topic,
            log_cert_topic,
            recent_signing_requests: HashMap::new(),
            signing_request_rate: HashMap::new(),
            recent_dkg_step_keys: HashMap::new(),
            dkg_step_rate: HashMap::new(),
            recent_share_v2_keys: HashMap::new(),
            share_v2_rate: HashMap::new(),
            peer_id,
            peer_count,
            identify_protocol,
        };

        // Subscribe to topics
        node.swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&node.orders_topic)
            .context("failed to subscribe to orders topic")?;
        node.swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&node.election_topic)
            .context("failed to subscribe to election topic")?;
        node.swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&node.signing_topic)
            .context("failed to subscribe to signing topic")?;
        node.swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&node.events_topic)
            .context("failed to subscribe to events topic")?;
        node.swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&node.peer_quote_topic)
            .context("failed to subscribe to peer-quote topic")?;
        node.swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&node.share_v2_topic)
            .context("failed to subscribe to share-v2 topic")?;
        node.swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&node.bootstrap_topic)
            .context("failed to subscribe to bootstrap topic")?;
        node.swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&node.dkg_step_topic)
            .context("failed to subscribe to dkg-step topic")?;
        for t in [&node.log_topic, &node.log_cert_topic] {
            node.swarm
                .behaviour_mut()
                .gossipsub
                .subscribe(t)
                .context("failed to subscribe to a log topic")?;
        }

        // Listen
        let addr: Multiaddr = listen_addr.parse().context("invalid listen address")?;
        node.swarm.listen_on(addr)?;

        info!(peer_id = %node.peer_id, "P2P node created");
        Ok(node)
    }

    /// Set publish channel (sequencer mode).
    pub fn set_publish_channel(&mut self, rx: mpsc::Receiver<OrderBatch>) {
        self.publish_rx = Some(rx);
    }

    /// Set election publish channel.
    pub fn set_election_publish_channel(&mut self, rx: mpsc::Receiver<ElectionMessage>) {
        self.election_outbound_rx = Some(rx);
    }

    /// Set signing request channel (withdrawal module sends requests here).
    pub fn set_signing_channel(&mut self, rx: mpsc::Receiver<SigningRelay>) {
        self.signing_request_rx = Some(rx);
    }

    /// REQ-8 PRG-2 part 3/4: wire the migration ceremony driver's
    /// delegation-collection channel. Caller (the admin migrate-state
    /// endpoint in PRG-2 part 4/4) sends one `PathADelegationRelay`
    /// per ceremony; the p2p run-loop publishes the corresponding
    /// `PathADelegationRequest` on the signing topic and forwards each
    /// peer's `Response` back via the relay's `responses_tx`.
    ///
    /// `#[allow(dead_code)]`: consumer (admin endpoint composing a
    /// `ComposedEnclaveApi<HttpEnclaveApi, LibP2PDelegationCollector>`)
    /// lands in PRG-2 part 4/4. Until then cargo's dead-code analysis
    /// flags this setter as unused — it's not, just not yet wired.
    #[allow(dead_code)]
    pub fn set_path_a_delegation_channel(&mut self, rx: mpsc::Receiver<PathADelegationRelay>) {
        self.path_a_delegation_rx = Some(rx);
    }

    /// β1: wire the membership-epoch ceremony driver's collection channel.
    /// Caller (the admin change-membership endpoint) sends one
    /// `MembershipEpochRelay` per ceremony; the run-loop publishes the
    /// corresponding `MembershipEpochRequest` on the signing topic and forwards
    /// each peer's `Response` back via the relay's `responses_tx`.
    ///
    /// `#[allow(dead_code)]`: the admin endpoint consumer lands in #119(d).
    #[allow(dead_code)]
    pub fn set_membership_epoch_channel(&mut self, rx: mpsc::Receiver<MembershipEpochRelay>) {
        self.membership_epoch_rx = Some(rx);
    }

    /// β4 Thread B: the governance/repro collection channel. Wired in main.rs
    /// with the operator trigger route (the next increment; same deferred
    /// deploy-wiring split β1's set_membership_epoch_channel used).
    #[allow(dead_code)]
    pub fn set_mrenclave_governance_channel(
        &mut self,
        rx: mpsc::Receiver<MrenclaveGovernanceRelay>,
    ) {
        self.mrenclave_governance_rx = Some(rx);
    }

    /// The local operator's approvals for peers' delegation / governance / repro signing requests
    /// (see [`crate::signing_approvals`]), and the receiving end through which approved held requests
    /// reach the run loop to be signed and published.
    pub fn set_signing_approvals(
        &mut self,
        approvals: Arc<crate::signing_approvals::SigningApprovals>,
        released: mpsc::Receiver<crate::signing_approvals::ParkedRequest>,
    ) {
        self.signing_approvals = Some(approvals);
        self.approved_signing_rx = Some(released);
    }

    /// Whether a delegation / governance / repro signing request relayed by `relay` (signed by
    /// `author`) comes from a member. Without `--member-peers` no peer qualifies for these.
    fn operator_signing_peer_allowed(&self, relay: &PeerId, author: Option<&PeerId>) -> bool {
        match self.member_peers {
            Some(ref allow) => member_allowed(allow, relay, author),
            None => false,
        }
    }

    /// The approval step for a peer's delegation / governance / repro request that passed the
    /// transport checks: `Some` to sign it now (a live local approval covers its content), `None` when
    /// it is held for the local operator (or, with no approval book, dropped).
    fn operator_approval(
        &self,
        req: crate::signing_approvals::ParkedRequest,
    ) -> Option<crate::signing_approvals::ParkedRequest> {
        use crate::signing_approvals::Admission;
        let Some(ref approvals) = self.signing_approvals else {
            warn!(
                req_id = %req.request_id,
                kind = req.key.kind(),
                "signing request from a peer dropped: this node takes no operator approvals"
            );
            return None;
        };
        match approvals.admit(req.clone()) {
            Admission::SignNow => Some(req),
            Admission::Parked => {
                warn!(
                    req_id = %req.request_id,
                    from = %req.from_peer,
                    content = %req.key.content_json(),
                    "signing request from a peer awaiting local operator approval \
                     (signing-pending / signing-approve)"
                );
                None
            }
            Admission::AlreadyParked => None,
        }
    }

    /// Sign an approved delegation / governance / repro request on the local enclave.
    async fn sign_operator_request(
        local: &LocalSigner,
        req: &crate::signing_approvals::ParkedRequest,
    ) -> SigningMessage {
        use crate::signing_approvals::ApprovalKey;
        match req.key {
            ApprovalKey::Delegation {
                mrenclave_new,
                ceremony_nonce,
            } => {
                Self::handle_path_a_delegation_request(
                    local,
                    &req.request_id,
                    &mrenclave_new,
                    &ceremony_nonce,
                )
                .await
            }
            ApprovalKey::Governance {
                op,
                mrenclave,
                proposed_epoch,
                prev_allowlist_hash,
            } => {
                Self::handle_mrenclave_governance_request(
                    local,
                    &req.request_id,
                    MrenclaveSignKind::Governance,
                    &mrenclave,
                    op,
                    proposed_epoch,
                    &prev_allowlist_hash,
                )
                .await
            }
            // The repro route signs the measurement alone; the other fields are not sent.
            ApprovalKey::Repro { mrenclave } => {
                Self::handle_mrenclave_governance_request(
                    local,
                    &req.request_id,
                    MrenclaveSignKind::Repro,
                    &mrenclave,
                    0,
                    0,
                    &[0u8; 32],
                )
                .await
            }
        }
    }

    /// #131 AC-BASE-2″ P2-c: the SPV-baseline collection channel. Wired in main.rs
    /// alongside the operator admin route (same deferred deploy-wiring split).
    #[allow(dead_code)]
    pub fn set_spv_baseline_channel(&mut self, rx: mpsc::Receiver<SpvBaselineRelay>) {
        self.spv_baseline_rx = Some(rx);
    }

    /// #131 §6: the UNL-policy collection channel.
    #[allow(dead_code)]
    pub fn set_unl_policy_channel(&mut self, rx: mpsc::Receiver<UnlPolicyRelay>) {
        self.unl_policy_rx = Some(rx);
    }

    pub fn set_unl_status_channel(&mut self, rx: mpsc::Receiver<UnlStatusRelay>) {
        self.unl_status_rx = Some(rx);
    }

    /// β3.2b: wire the membership-change driver's apply-broadcast channel. The
    /// driver sends one `MembershipApplyRelay` per apply step (seal / confirm);
    /// the run-loop applies it to the LOCAL enclave + broadcasts `MembershipApply`
    /// and forwards each node's ack `Response` back via `responses_tx`.
    #[allow(dead_code)]
    pub fn set_membership_apply_channel(&mut self, rx: mpsc::Receiver<MembershipApplyRelay>) {
        self.membership_apply_rx = Some(rx);
    }

    /// #131 AC-BASE-2″ P2-c: wire the SPV baseline ceremony's apply-broadcast channel. The
    /// driver sends one `SpvBaselineApplyRelay` once the 2-of-N bundle is assembled; the
    /// run-loop applies it to the LOCAL enclave + broadcasts `SpvBaselineApply` and forwards
    /// each node's ack `Response` back via `responses_tx`, so EVERY node seals its own
    /// `reserves_ledger_floor` (not just the leader).
    #[allow(dead_code)]
    pub fn set_spv_baseline_apply_channel(&mut self, rx: mpsc::Receiver<SpvBaselineApplyRelay>) {
        self.spv_baseline_apply_rx = Some(rx);
    }

    /// Set events publish channel (sequencer sends events to broadcast).
    pub fn set_events_publish_channel(&mut self, rx: mpsc::Receiver<StateEvent>) {
        self.events_publish_rx = Some(rx);
    }

    /// Set events inbound channel (validator receives events to apply).
    pub fn set_events_inbound_channel(&mut self, tx: mpsc::Sender<StateEvent>) {
        self.events_inbound_tx = Some(tx);
    }

    /// Path A: set the channel a local periodic task uses to publish own
    /// peer-quote announcements onto gossipsub.
    pub fn set_peer_quote_publish_channel(&mut self, rx: mpsc::Receiver<PeerQuoteMessage>) {
        self.peer_quote_publish_rx = Some(rx);
    }

    /// Path A: set the channel received peer-quote announcements are
    /// forwarded to (consumer calls `/v1/pool/attest/verify-peer-quote`).
    pub fn set_peer_quote_inbound_channel(&mut self, tx: mpsc::Sender<PeerQuoteMessage>) {
        self.peer_quote_inbound_tx = Some(tx);
    }

    /// Path A: set the channel a local export task uses to publish v2 share
    /// envelopes destined for a specific recipient peer.
    pub fn set_share_v2_publish_channel(&mut self, rx: mpsc::Receiver<ShareEnvelopeV2Message>) {
        self.share_v2_publish_rx = Some(rx);
    }

    /// Path A: set the channel received share envelopes addressed to us are
    /// forwarded to (consumer calls `/v1/pool/frost/share-import-v2`).
    pub fn set_share_v2_inbound_channel(&mut self, tx: mpsc::Sender<ShareEnvelopeV2Message>) {
        self.share_v2_inbound_tx = Some(tx);
    }

    /// β3.2c: set the channel the join task uses to publish bootstrap
    /// Request/Deliver messages onto the mesh.
    pub fn set_bootstrap_publish_channel(&mut self, rx: mpsc::Receiver<BootstrapMessage>) {
        self.bootstrap_publish_rx = Some(rx);
    }

    /// β3.2c: set the channel received bootstrap Request/Deliver messages are
    /// forwarded to (the join task drives export on Request / import on Deliver).
    pub fn set_bootstrap_inbound_channel(&mut self, tx: mpsc::Sender<BootstrapMessage>) {
        self.bootstrap_inbound_tx = Some(tx);
    }

    /// REQ-β3.2c-impl (D-1 PERSIST): give this node a DB handle so it retains the
    /// current membership tuple at each successful Seal/Bootstrap apply. Optional
    /// — without it retention is disabled (pg is optional) and this node cannot
    /// serve a join, but seals still succeed (the enclave stays canonical).
    pub fn set_db_handle(&mut self, db: crate::db::Db) {
        self.db = Some(db);
    }

    /// REQ-β3.2c-impl (D-1/D-2): after a SUCCESSFUL Seal/Bootstrap apply, replace
    /// this node's retained current-epoch membership tuple so it can later serve
    /// a joining newcomer (`bootstrap-bundle-export`). No-op if the payload
    /// carries no membership tuple (Confirm / GovernMrenclave). At genesis
    /// (Bootstrap) attesting == authority (self-authorising). `confirmed_epoch`
    /// is stored = authority_epoch optimistically: the D-5 sync-gate re-checks the
    /// LIVE enclave sync-state at SERVE time, so a node not actually in-sync will
    /// not serve regardless.
    ///
    /// Takes `&Db` (Send+Sync), NOT `&self`: the run-loop future is `tokio::spawn`
    /// -ed and `P2PNode` is not `Sync`, so holding `&self` across the upsert
    /// `.await` would make that future non-Send. The caller pulls the db ref.
    async fn persist_retention(db: &crate::db::Db, payload: &MembershipApplyPayload) {
        let tuple = match payload {
            MembershipApplyPayload::Seal {
                escrow_hex,
                proposed_epoch,
                prev_epoch_hash_hex,
                new_signers,
                new_quorum,
                quorum_bundle_hex,
                attesting_signers,
                attesting_quorum,
                desc_op,
                desc_member_hex,
                descriptor_sigs_hex,
            } => crate::db::CurrentMembershipBundle {
                escrow_hex: escrow_hex.clone(),
                authority_epoch: *proposed_epoch,
                confirmed_epoch: *proposed_epoch,
                prev_epoch_hash_hex: prev_epoch_hash_hex.clone(),
                authority_signers_hex: pack_membership_signers(new_signers),
                authority_signer_count: new_signers.len() as u32,
                authority_quorum: *new_quorum,
                attesting_signers_hex: pack_membership_signers(attesting_signers),
                attesting_signer_count: attesting_signers.len() as u32,
                attesting_quorum: *attesting_quorum,
                quorum_bundle_hex: quorum_bundle_hex.clone(),
                desc_op: *desc_op,
                desc_member_hex: desc_member_hex.clone(),
                descriptor_sigs_hex: descriptor_sigs_hex.clone(),
            },
            MembershipApplyPayload::Bootstrap {
                escrow_hex,
                epoch,
                prev_epoch_hash_hex,
                signers,
                quorum,
                quorum_bundle_hex,
                descriptor_sigs_hex,
            } => {
                // Genesis is self-authorising: attesting == authority == signers.
                let packed = pack_membership_signers(signers);
                crate::db::CurrentMembershipBundle {
                    escrow_hex: escrow_hex.clone(),
                    authority_epoch: *epoch,
                    confirmed_epoch: *epoch,
                    prev_epoch_hash_hex: prev_epoch_hash_hex.clone(),
                    authority_signers_hex: packed.clone(),
                    authority_signer_count: signers.len() as u32,
                    authority_quorum: *quorum,
                    attesting_signers_hex: packed,
                    attesting_signer_count: signers.len() as u32,
                    attesting_quorum: *quorum,
                    quorum_bundle_hex: quorum_bundle_hex.clone(),
                    // the founding SET descriptor (epoch 1, all-zero member)
                    desc_op: crate::membership_coordinator::MEMBERSHIP_DESC_OP_SET,
                    desc_member_hex: "00".repeat(32),
                    descriptor_sigs_hex: descriptor_sigs_hex.clone(),
                }
            }
            // Confirm / GovernMrenclave carry no membership tuple to retain.
            _ => return,
        };
        db.upsert_current_membership_bundle(&tuple).await;
    }

    /// Phase 2.1c-D: set the channel that DKG ceremony coordination
    /// messages are pulled from (leader's admin route + each follower's
    /// step handler use it to publish on `dkg-step` topic).
    pub fn set_dkg_step_publish_channel(&mut self, rx: mpsc::Receiver<DkgStepMessage>) {
        self.dkg_step_publish_rx = Some(rx);
    }

    /// Phase 2.1c-D: set the channel that received DKG-step messages
    /// are forwarded to (the local follower step handler).
    pub fn set_dkg_step_inbound_channel(&mut self, tx: mpsc::Sender<DkgStepMessage>) {
        self.dkg_step_inbound_tx = Some(tx);
    }

    /// Path A: set our local ECDH pubkey (33-byte compressed, lowercase hex).
    /// Used as the recipient filter on the v2 share topic — messages whose
    /// `recipient_pubkey` doesn't match are dropped before forwarding.
    pub fn set_local_ecdh_pubkey(&mut self, pk_hex: String) {
        info!(ecdh_pubkey = %pk_hex, "P2P: local ECDH pubkey configured");
        self.local_ecdh_pubkey = Some(pk_hex.to_lowercase());
    }

    /// The local signer, if one is set (its session key is already canonical bare hex).
    pub fn local_signer(&self) -> Option<&LocalSigner> {
        self.local_signer.as_ref()
    }

    /// Set local signer credentials for handling incoming signing requests.
    pub fn set_local_signer(&mut self, mut signer: LocalSigner) {
        // GEN-3-R1 (RESP-β4-B-genesis-impl): canonicalize session_key to bare hex
        // at this SINGLE boundary, so a future `from_hex` route can't re-introduce
        // the 0-consents stall even via a direct `.session_key` read. See
        // [`canonical_session_key`].
        signer.session_key = canonical_session_key(&signer.session_key).to_string();
        info!(xrpl_addr = %signer.xrpl_address, "P2P signing relay: local signer configured");
        self.local_signer = Some(signer);
    }

    /// X-C1: set the escrow r-address the local enclave is allowed to
    /// sign withdrawals *from*. Signing requests whose `Account` field
    /// doesn't match this are rejected. Without this set, all signing
    /// requests fail closed.
    pub fn set_escrow_address(&mut self, escrow: String) {
        info!(escrow = %escrow, "P2P signing relay: escrow address configured");
        self.escrow_xrpl_address = Some(escrow);
    }

    /// Install this node's cosigner config (local escrow + its OWN XRPL endpoint).
    /// Without it, this node never cosigns (fail-closed).
    #[allow(dead_code)]
    pub fn set_cosigner_config(&mut self, cfg: NodeCosignerConfig) {
        info!(
            escrow = %cfg.escrow_r,
            endpoint = %cfg.xrpl_endpoint,
            "P2P: cosigner config set (own XRPL endpoint for the §6 UNL-policy check)"
        );
        self.reserves_baseline_config = Some(cfg);
    }

    /// Turn on the replicated-log transport. Refused unless the member peers are configured: the log
    /// topics and the fetch protocol only ever talk to members, and an open log transport is never the
    /// default.
    pub fn enable_log_transport(
        &mut self,
        store_dir: std::path::PathBuf,
        inbound: mpsc::Sender<crate::log_transport::LogInbound>,
        outbound: mpsc::Receiver<crate::log_transport::LogOutbound>,
    ) -> Result<()> {
        // `set_member_peers` stores an empty list as `None`, so "configured" means non-empty.
        anyhow::ensure!(
            self.member_peers.is_some(),
            "the log transport needs --member-peers"
        );
        self.log_store_dir = Some(store_dir);
        self.log_inbound_tx = Some(inbound);
        self.log_outbound_rx = Some(outbound);
        Ok(())
    }

    /// 10d-1c: hand election messages to the election task directly (members only, like every log
    /// message). Without it they go to the log loop, which drops them.
    pub fn enable_election(
        &mut self,
        tx: mpsc::Sender<(PeerId, crate::log_election::Msg)>,
    ) -> Result<()> {
        anyhow::ensure!(
            self.log_inbound_tx.is_some(),
            "the election needs the log transport"
        );
        self.log_election_tx = Some(tx);
        Ok(())
    }

    /// Count the log and election messages dropped for a full queue in this status.
    pub fn report_drops_to(&mut self, health: Arc<crate::log_node::LogHealth>) {
        self.log_health = Some(health);
    }

    fn count_drop(&self, q: crate::log_node::DropQueue) -> u64 {
        self.log_health.as_ref().map_or(0, |h| h.count_drop(q))
    }

    /// D11.3 rejoin: answer member peers' head-report requests through `asks` (a task that asks this
    /// node's enclave). Without it, requests are refused (the requester sees a failed attempt).
    pub fn enable_head_reports(
        &mut self,
        asks: mpsc::Sender<crate::log_transport::HeadReportAsk>,
    ) -> Result<()> {
        anyhow::ensure!(
            self.member_peers.is_some(),
            "head reports need --member-peers"
        );
        self.head_report_ask_tx = Some(asks);
        Ok(())
    }

    /// Answer member peers' NACK requests through `asks` (a task that asks this node's enclave).
    /// Without it, requests are refused (the requester sees a failed attempt).
    pub fn enable_nack_serve(
        &mut self,
        asks: mpsc::Sender<crate::log_transport::NackAsk>,
    ) -> Result<()> {
        anyhow::ensure!(self.member_peers.is_some(), "NACKs need --member-peers");
        self.nack_ask_tx = Some(asks);
        Ok(())
    }

    /// O-c: serve member peers' state-transfer requests through `asks` (a task that asks this node's
    /// enclave). Without it, requests are refused.
    pub fn enable_xfer_serve(
        &mut self,
        asks: mpsc::Sender<crate::log_xfer::XferAsk>,
    ) -> Result<()> {
        anyhow::ensure!(
            self.member_peers.is_some(),
            "state transfer needs --member-peers"
        );
        self.xfer_ask_tx = Some(asks);
        Ok(())
    }

    fn on_xfer_event(
        &mut self,
        ev: request_response::Event<crate::log_xfer::XferReq, crate::log_xfer::XferResponse>,
    ) {
        use request_response::{Event, Message};
        match ev {
            Event::Message {
                peer,
                message:
                    Message::Request {
                        request, channel, ..
                    },
                ..
            } => {
                let member = self
                    .member_peers
                    .as_ref()
                    .is_some_and(|m| m.contains(&peer));
                let Some(tx) = self.xfer_ask_tx.clone().filter(|_| member) else {
                    warn!(peer = %peer, "state transfer request refused (not served here or not a member)");
                    return;
                };
                if self.xfer_pending.len() >= LOG_XFER_MAX_STREAMS {
                    warn!(peer = %peer, "state transfer request refused (too many in flight)");
                    return;
                }
                let id = self.xfer_next;
                self.xfer_next = self.xfer_next.wrapping_add(1);
                self.xfer_pending.insert(id, channel);
                let (reply, rx) = tokio::sync::oneshot::channel();
                let done = self.xfer_done_tx.clone();
                if tx
                    .try_send(crate::log_xfer::XferAsk {
                        req: request,
                        reply,
                    })
                    .is_err()
                {
                    self.xfer_pending.remove(&id);
                    warn!(peer = %peer, "state transfer request refused (the enclave task is busy or gone)");
                    return;
                }
                tokio::spawn(async move {
                    let r = tokio::time::timeout(LOG_XFER_TIMEOUT, rx)
                        .await
                        .ok()
                        .and_then(|r| r.ok())
                        .flatten();
                    let _ = done.send((id, r)).await;
                });
            }
            Event::Message {
                message:
                    Message::Response {
                        request_id,
                        response,
                    },
                ..
            } => {
                if let Some(tx) = self.log_xfers.remove(&request_id) {
                    let _ = tx.send(Ok(response));
                }
            }
            Event::OutboundFailure {
                peer,
                request_id,
                error,
                ..
            } => {
                if let Some(tx) = self.log_xfers.remove(&request_id) {
                    let _ = tx.send(Err(anyhow::anyhow!(
                        "state transfer request to {peer} failed: {error}"
                    )));
                }
            }
            Event::InboundFailure { peer, error, .. } => {
                debug!(peer = %peer, "state transfer inbound: {error}")
            }
            Event::ResponseSent { .. } => {}
        }
    }

    fn on_nack_event(
        &mut self,
        ev: request_response::Event<
            crate::log_transport::NackRequest,
            crate::log_transport::NackResponse,
        >,
    ) {
        use request_response::{Event, Message};
        match ev {
            Event::Message {
                peer,
                message:
                    Message::Request {
                        request, channel, ..
                    },
                ..
            } => {
                let member = self
                    .member_peers
                    .as_ref()
                    .is_some_and(|m| m.contains(&peer));
                let Some(tx) = self.nack_ask_tx.clone().filter(|_| member) else {
                    warn!(peer = %peer, "NACK request refused (not served here or not a member)");
                    return;
                };
                if self.nack_pending.len() >= LOG_NACK_MAX_STREAMS {
                    warn!(peer = %peer, "NACK request refused (too many in flight)");
                    return;
                }
                let id = self.nack_next;
                self.nack_next = self.nack_next.wrapping_add(1);
                self.nack_pending.insert(id, channel);
                let (reply, rx) = tokio::sync::oneshot::channel();
                let done = self.nack_done_tx.clone();
                if tx
                    .try_send(crate::log_transport::NackAsk {
                        req: request,
                        reply,
                    })
                    .is_err()
                {
                    self.nack_pending.remove(&id);
                    warn!(peer = %peer, "NACK request refused (the enclave task is busy or gone)");
                    return;
                }
                tokio::spawn(async move {
                    let r = tokio::time::timeout(LOG_FETCH_TIMEOUT, rx)
                        .await
                        .ok()
                        .and_then(|r| r.ok())
                        .unwrap_or(crate::log_transport::NackResponse::None);
                    let _ = done.send((id, r)).await;
                });
            }
            Event::Message {
                message:
                    Message::Response {
                        request_id,
                        response,
                    },
                ..
            } => {
                if let Some(tx) = self.log_nacks.remove(&request_id) {
                    let _ = tx.send(Ok(response));
                }
            }
            Event::OutboundFailure {
                peer,
                request_id,
                error,
                ..
            } => {
                if let Some(tx) = self.log_nacks.remove(&request_id) {
                    let _ = tx.send(Err(anyhow::anyhow!(
                        "NACK request to {peer} failed: {error}"
                    )));
                }
            }
            Event::InboundFailure { peer, error, .. } => {
                debug!(peer = %peer, "NACK inbound: {error}")
            }
            Event::ResponseSent { .. } => {}
        }
    }

    fn on_head_report_event(
        &mut self,
        ev: request_response::Event<
            [u8; crate::log_transport::HEAD_REPORT_CHALLENGE_LEN],
            crate::log_transport::HeadReportResponse,
        >,
    ) {
        use request_response::{Event, Message};
        match ev {
            Event::Message {
                peer,
                message:
                    Message::Request {
                        request, channel, ..
                    },
                ..
            } => {
                let member = self
                    .member_peers
                    .as_ref()
                    .is_some_and(|m| m.contains(&peer));
                let Some(tx) = self.head_report_ask_tx.clone().filter(|_| member) else {
                    warn!(peer = %peer, "head report refused (not served here or not a member)");
                    return;
                };
                if self.head_report_pending.len() >= LOG_HEAD_REPORT_MAX_STREAMS {
                    warn!(peer = %peer, "head report refused (too many in flight)");
                    return;
                }
                let id = self.head_report_next;
                self.head_report_next = self.head_report_next.wrapping_add(1);
                self.head_report_pending.insert(id, channel);
                let (reply, rx) = tokio::sync::oneshot::channel();
                let done = self.head_report_done_tx.clone();
                if tx
                    .try_send(crate::log_transport::HeadReportAsk {
                        challenge: request,
                        reply,
                    })
                    .is_err()
                {
                    self.head_report_pending.remove(&id);
                    warn!(peer = %peer, "head report refused (the enclave task is busy or gone)");
                    return;
                }
                tokio::spawn(async move {
                    let r = tokio::time::timeout(LOG_FETCH_TIMEOUT, rx)
                        .await
                        .ok()
                        .and_then(|r| r.ok())
                        .flatten();
                    let _ = done.send((id, r)).await;
                });
            }
            Event::Message {
                message:
                    Message::Response {
                        request_id,
                        response,
                    },
                ..
            } => {
                if let Some(tx) = self.log_head_reports.remove(&request_id) {
                    let _ = tx.send(Ok(response));
                }
            }
            Event::OutboundFailure {
                peer,
                request_id,
                error,
                ..
            } => {
                if let Some(tx) = self.log_head_reports.remove(&request_id) {
                    let _ = tx.send(Err(anyhow::anyhow!(
                        "head report from {peer} failed: {error}"
                    )));
                }
            }
            Event::InboundFailure { peer, error, .. } => {
                debug!(peer = %peer, "head report inbound: {error}")
            }
            Event::ResponseSent { .. } => {}
        }
    }

    fn log_member(&self, relay: &PeerId, author: Option<&PeerId>) -> bool {
        self.member_peers
            .as_ref()
            .is_some_and(|m| member_allowed(m, relay, author))
    }

    /// A message on a log topic: dropped unless the transport is on and it comes from a member (author
    /// and relay); parsed strictly; handed to the log loop with its author.
    async fn on_log_gossip(&mut self, relay: &PeerId, message: &gossipsub::Message) {
        let Some(tx) = self.log_inbound_tx.clone() else {
            return;
        };
        if !self.log_member(relay, message.source.as_ref()) {
            warn!(relay = %relay, "dropping log message from outside the member peers");
            return;
        }
        let Some(author) = message.source else { return };
        match crate::log_wire::parse_gossip(&message.data) {
            // never `.await` a consumer here: a busy log loop must not stall this swarm, which also
            // carries the leader's beats. A full queue drops the message; the follower fetches what it
            // misses by seq, and the election tolerates loss.
            Ok(crate::log_wire::Parsed::Election(m)) if self.log_election_tx.is_some() => {
                let etx = self.log_election_tx.as_ref().expect("checked");
                if let Err(e) = etx.try_send((author, m)) {
                    let n = self.count_drop(crate::log_node::DropQueue::Election);
                    warn!(
                        dropped_total = n,
                        "election queue: dropping a message ({e})"
                    );
                }
            }
            Ok(msg) => {
                if let Err(e) = tx.try_send(crate::log_transport::LogInbound { author, msg }) {
                    let n = self.count_drop(crate::log_node::DropQueue::Log);
                    warn!(dropped_total = n, "log queue: dropping a log message ({e})");
                }
            }
            Err(e) => warn!(author = %author, "invalid log message: {:#}", e),
        }
    }

    fn on_log_outbound(&mut self, out: crate::log_transport::LogOutbound) {
        use crate::log_transport::LogOutbound;
        match out {
            LogOutbound::Publish(out) => {
                let g = out.gossip();
                let topic = match g {
                    crate::log_wire::LogGossip::Announce { .. }
                    | crate::log_wire::LogGossip::ElectVote { .. }
                    | crate::log_wire::LogGossip::ElectReply { .. }
                    | crate::log_wire::LogGossip::ElectBeat { .. }
                    | crate::log_wire::LogGossip::ElectAck { .. }
                    | crate::log_wire::LogGossip::ElectTimeoutNow { .. }
                    | crate::log_wire::LogGossip::Propose { .. }
                    | crate::log_wire::LogGossip::Caps { .. }
                    | crate::log_wire::LogGossip::CapsKind6 { .. } => self.log_topic.clone(),
                    crate::log_wire::LogGossip::Applied { .. }
                    | crate::log_wire::LogGossip::View { .. }
                    | crate::log_wire::LogGossip::ShareRequest { .. } => {
                        self.log_cert_topic.clone()
                    }
                };
                let data = match serde_json::to_vec(g) {
                    Ok(d) if d.len() <= crate::log_wire::MAX_GOSSIP_LEN => d,
                    Ok(d) => {
                        return error!(
                            len = d.len(),
                            "log message over the gossip cap; not published"
                        )
                    }
                    Err(e) => return error!("serialising a log message: {e}"),
                };
                if let Err(e) = self.swarm.behaviour_mut().gossipsub.publish(topic, data) {
                    debug!("log publish: {e}");
                }
            }
            LogOutbound::Fetch {
                kind,
                seq,
                peer,
                reply,
            } => {
                if !self
                    .member_peers
                    .as_ref()
                    .is_some_and(|m| m.contains(&peer))
                {
                    let _ = reply.send(Err(anyhow::anyhow!("{peer} is not a member peer")));
                    return;
                }
                let id = self
                    .swarm
                    .behaviour_mut()
                    .log_fetch
                    .send_request(&peer, (kind, seq));
                self.log_fetches.insert(id, reply);
            }
            LogOutbound::HeadReport {
                challenge,
                peer,
                reply,
            } => {
                if !self
                    .member_peers
                    .as_ref()
                    .is_some_and(|m| m.contains(&peer))
                {
                    let _ = reply.send(Err(anyhow::anyhow!("{peer} is not a member peer")));
                    return;
                }
                let id = self
                    .swarm
                    .behaviour_mut()
                    .log_head_report
                    .send_request(&peer, challenge);
                self.log_head_reports.insert(id, reply);
            }
            LogOutbound::Nack { req, peer, reply } => {
                if !self
                    .member_peers
                    .as_ref()
                    .is_some_and(|m| m.contains(&peer))
                {
                    let _ = reply.send(Err(anyhow::anyhow!("{peer} is not a member peer")));
                    return;
                }
                let id = self.swarm.behaviour_mut().log_nack.send_request(&peer, req);
                self.log_nacks.insert(id, reply);
            }
            LogOutbound::Xfer { req, peer, reply } => {
                if !self
                    .member_peers
                    .as_ref()
                    .is_some_and(|m| m.contains(&peer))
                {
                    let _ = reply.send(Err(anyhow::anyhow!("{peer} is not a member peer")));
                    return;
                }
                let id = self.swarm.behaviour_mut().log_xfer.send_request(&peer, req);
                self.log_xfers.insert(id, reply);
            }
        }
    }

    fn on_log_fetch_event(
        &mut self,
        ev: request_response::Event<
            (crate::log_wire::FetchKind, u64),
            crate::log_transport::FetchResponse,
        >,
    ) {
        use request_response::{Event, Message};
        match ev {
            Event::Message {
                peer,
                message:
                    Message::Request {
                        request, channel, ..
                    },
                ..
            } => {
                let member = self
                    .member_peers
                    .as_ref()
                    .is_some_and(|m| m.contains(&peer));
                let Some(dir) = self.log_store_dir.as_ref().filter(|_| member) else {
                    // Not served: dropping the channel fails the requester's attempt.
                    warn!(peer = %peer, seq = request.1, "log fetch refused (transport off or not a member)");
                    return;
                };
                let res = crate::log_transport::served(dir, request.0, request.1);
                let _ = self
                    .swarm
                    .behaviour_mut()
                    .log_fetch
                    .send_response(channel, res);
            }
            Event::Message {
                message:
                    Message::Response {
                        request_id,
                        response,
                    },
                ..
            } => {
                if let Some(tx) = self.log_fetches.remove(&request_id) {
                    let _ = tx.send(Ok(response));
                }
            }
            Event::OutboundFailure {
                peer,
                request_id,
                error,
                ..
            } => {
                if let Some(tx) = self.log_fetches.remove(&request_id) {
                    let _ = tx.send(Err(anyhow::anyhow!(
                        "log fetch from {peer} failed: {error}"
                    )));
                }
            }
            Event::InboundFailure { peer, error, .. } => {
                debug!(peer = %peer, "log fetch inbound: {error}")
            }
            Event::ResponseSent { .. } => {}
        }
    }

    /// The cluster's member peers (operator config). When set, election and signing messages are
    /// accepted only when BOTH their signed author and the peer that relayed them are members; the log
    /// topics require it. An empty list leaves the topics open (legacy, logs a warning).
    ///
    /// This is a transport control (who may speak), not authority: what a message may DO is decided by
    /// the enclave's member signatures at the sealed signer-list quorum.
    pub fn set_member_peers(&mut self, peers: Vec<PeerId>) {
        if peers.is_empty() {
            warn!("P2P: no member peers configured — election and signing accept any peer");
            self.member_peers = None;
        } else {
            info!(count = peers.len(), "P2P: member peer allowlist configured");
            self.member_peers = Some(peers.into_iter().collect());
        }
    }

    /// Connect to a peer (bootstrap).
    pub fn dial(&mut self, addr: &str) -> Result<()> {
        let multiaddr: Multiaddr = addr.parse().context("invalid peer address")?;
        if let Some(id) = peer_id_of(&multiaddr) {
            if !self.redial.iter().any(|(p, _)| *p == id) {
                self.redial.push((id, multiaddr.clone()));
            }
        }
        self.swarm.dial(multiaddr)?;
        Ok(())
    }

    /// Redial every start-time peer that is not connected (see `redial`).
    fn redial_disconnected(&mut self) {
        let due: Vec<Multiaddr> = self
            .redial
            .iter()
            .filter(|(id, _)| !self.swarm.is_connected(id))
            .map(|(_, a)| a.clone())
            .collect();
        for a in due {
            if let Err(e) = self.swarm.dial(a.clone()) {
                tracing::debug!(addr = %a, "redial: {e}");
            }
        }
    }

    /// Publish an order batch (sequencer only).
    pub fn publish_batch(&mut self, batch: &OrderBatch) -> Result<()> {
        let data = serde_json::to_vec(batch).context("failed to serialize batch")?;
        self.swarm
            .behaviour_mut()
            .gossipsub
            .publish(self.orders_topic.clone(), data)
            .map_err(|e| anyhow::anyhow!("publish failed: {e}"))?;
        Ok(())
    }

    fn publish_election(&mut self, msg: &ElectionMessage) -> Result<()> {
        let data = serde_json::to_vec(msg).context("failed to serialize election msg")?;
        self.swarm
            .behaviour_mut()
            .gossipsub
            .publish(self.election_topic.clone(), data)
            .map_err(|e| anyhow::anyhow!("election publish failed: {e}"))?;
        Ok(())
    }

    fn publish_signing(&mut self, msg: &SigningMessage) -> Result<()> {
        let data = serde_json::to_vec(msg).context("failed to serialize signing msg")?;
        self.swarm
            .behaviour_mut()
            .gossipsub
            .publish(self.signing_topic.clone(), data)
            .map_err(|e| anyhow::anyhow!("signing publish failed: {e}"))?;
        Ok(())
    }

    /// X-C1: record a request_id as seen; return `false` if it was
    /// already in the window (replay). Also purges entries older than
    /// `SIGNING_REPLAY_TTL` on insertion so the map stays bounded.
    fn mark_signing_request_fresh(&mut self, request_id: &str) -> bool {
        let now = Instant::now();
        self.recent_signing_requests
            .retain(|_, seen| now.duration_since(*seen) < SIGNING_REPLAY_TTL);
        if self.recent_signing_requests.contains_key(request_id) {
            return false;
        }
        self.recent_signing_requests
            .insert(request_id.to_string(), now);
        true
    }

    /// X-C1: token-bucket-style check on incoming signing traffic from
    /// one peer. Returns `true` if the request is within budget and
    /// records the hit; `false` if the peer has exceeded
    /// `SIGNING_RATE_MAX_PER_WINDOW` in the trailing
    /// `SIGNING_RATE_WINDOW`.
    fn check_signing_rate(&mut self, peer: &PeerId) -> bool {
        let now = Instant::now();
        let q = self.signing_request_rate.entry(*peer).or_default();
        while let Some(front) = q.front() {
            if now.duration_since(*front) >= SIGNING_RATE_WINDOW {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= SIGNING_RATE_MAX_PER_WINDOW {
            return false;
        }
        q.push_back(now);
        true
    }

    /// F-5-P2P-M1 (perp RESP-5): record a DKG-step message key as seen.
    /// Returns `false` if the same key was already in the window (replay).
    /// Key format: `<ceremony_id>:<type_tag>[:<pid>]`. Cleans entries
    /// older than `DKG_STEP_REPLAY_TTL` on insertion.
    fn mark_dkg_step_fresh(&mut self, key: &str) -> bool {
        let now = Instant::now();
        self.recent_dkg_step_keys
            .retain(|_, seen| now.duration_since(*seen) < DKG_STEP_REPLAY_TTL);
        if self.recent_dkg_step_keys.contains_key(key) {
            return false;
        }
        self.recent_dkg_step_keys.insert(key.to_string(), now);
        true
    }

    /// F-5-P2P-M1: per-peer rate limit on DKG-step inbound. Same shape
    /// as `check_signing_rate` but for the dkg-step topic.
    fn check_dkg_step_rate(&mut self, peer: &PeerId) -> bool {
        let now = Instant::now();
        let q = self.dkg_step_rate.entry(*peer).or_default();
        while let Some(front) = q.front() {
            if now.duration_since(*front) >= DKG_STEP_RATE_WINDOW {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= DKG_STEP_RATE_MAX_PER_WINDOW {
            return false;
        }
        q.push_back(now);
        true
    }

    /// F-5-P2P-L3 (perp RESP-5): replay guard for share-v2 envelopes.
    fn mark_share_v2_fresh(&mut self, key: &str) -> bool {
        let now = Instant::now();
        self.recent_share_v2_keys
            .retain(|_, seen| now.duration_since(*seen) < SHARE_V2_REPLAY_TTL);
        if self.recent_share_v2_keys.contains_key(key) {
            return false;
        }
        self.recent_share_v2_keys.insert(key.to_string(), now);
        true
    }

    /// F-5-P2P-L3: per-peer rate limit on share-v2 inbound.
    fn check_share_v2_rate(&mut self, peer: &PeerId) -> bool {
        let now = Instant::now();
        let q = self.share_v2_rate.entry(*peer).or_default();
        while let Some(front) = q.front() {
            if now.duration_since(*front) >= SHARE_V2_RATE_WINDOW {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= SHARE_V2_RATE_MAX_PER_WINDOW {
            return false;
        }
        q.push_back(now);
        true
    }

    /// X-C1: validate an incoming signing request against policy and
    /// re-derive the multi-signing hash from the tx. Returns the hash
    /// on success, or an error message suitable for a Response payload.
    ///
    /// Dispatcher: per-`TransactionType` validators carry tx-type-specific
    /// business rules (allowed only `Payment` and `SignerListSet`); the
    /// universal checks (escrow source binding, multisig marker, local
    /// signer identity) live here so every allowed type inherits them.
    /// Per `SECURITY-REAUDIT-4` X-C1 invariants — receiver re-derives the
    /// hash from the unsigned tx after policy passes, never trusts a
    /// hash from the wire.
    fn validate_signing_policy(
        local_signer: &LocalSigner,
        escrow_xrpl_address: Option<&str>,
        unsigned_tx: &serde_json::Value,
        signer_account_id_hex: &str,
    ) -> Result<[u8; 32], String> {
        let escrow = escrow_xrpl_address
            .ok_or_else(|| "escrow address not configured — refusing to sign".to_string())?;

        let tx_obj = unsigned_tx
            .as_object()
            .ok_or_else(|| "unsigned_tx is not a JSON object".to_string())?;

        let tx_type = tx_obj
            .get("TransactionType")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "missing TransactionType".to_string())?;

        // Per-tx-type business validation. Every entry below MUST also
        // satisfy the universal checks that follow this match.
        match tx_type {
            "Payment" => Self::validate_payment_specific(tx_obj, escrow)?,
            "SignerListSet" => Self::validate_signerlist_set_specific(tx_obj, escrow)?,
            other => return Err(format!("disallowed TransactionType: {other}")),
        }

        // ── Universal checks (apply to every allowed tx type) ──────

        let account = tx_obj
            .get("Account")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "missing Account".to_string())?;
        if account != escrow {
            return Err(format!(
                "Account {account} does not match configured escrow {escrow}"
            ));
        }

        match tx_obj.get("SigningPubKey").and_then(|v| v.as_str()) {
            Some("") => {}
            Some(other) => {
                return Err(format!(
                    "SigningPubKey must be empty for multisig, got '{other}'"
                ))
            }
            None => return Err("missing SigningPubKey (must be \"\")".to_string()),
        }

        let acct_id_bytes = hex::decode(signer_account_id_hex.trim_start_matches("0x"))
            .map_err(|e| format!("signer_account_id_hex: {e}"))?;
        if acct_id_bytes.len() != 20 {
            return Err(format!(
                "signer_account_id must be 20 bytes, got {}",
                acct_id_bytes.len()
            ));
        }
        let expected_acct_id = crate::xrpl_signer::decode_xrpl_address(&local_signer.xrpl_address)
            .map_err(|e| format!("local xrpl_address decode: {e}"))?;
        if acct_id_bytes.as_slice() != expected_acct_id.as_slice() {
            return Err("signer_account_id does not match local signer".to_string());
        }

        let mut acct_arr = [0u8; 20];
        acct_arr.copy_from_slice(&acct_id_bytes);
        xrpl_mithril_codec::signing::multi_signing_hash(tx_obj, &acct_arr)
            .map_err(|e| format!("multi_signing_hash failed: {e:?}"))
    }

    /// Per-`TransactionType` validator for Payment. Pre-existing audited
    /// behaviour (X-C1): destination present, non-empty, distinct from
    /// escrow, looks like an r-address; amount field present (codec
    /// validates the binary shape downstream).
    fn validate_payment_specific(
        tx_obj: &serde_json::Map<String, serde_json::Value>,
        escrow: &str,
    ) -> Result<(), String> {
        let destination = tx_obj
            .get("Destination")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "missing Destination".to_string())?;
        if destination.is_empty() {
            return Err("empty Destination".to_string());
        }
        if destination == escrow {
            return Err("Destination equals escrow — self-loop rejected".to_string());
        }
        if !destination.starts_with('r') {
            return Err(format!("Destination is not an r-address: {destination}"));
        }
        if tx_obj.get("Amount").is_none() {
            return Err("missing Amount".to_string());
        }
        Ok(())
    }

    /// Per-`TransactionType` validator for SignerListSet (governance —
    /// membership change of the escrow's multisig list). New as of
    /// Phase 2.2; subject to the audit-bar X-C1 invariants. The
    /// universal checks in `validate_signing_policy` cover Account,
    /// SigningPubKey, and signer-identity binding; this function adds
    /// the SignerListSet-specific constraints.
    ///
    /// Constraints (all must hold; see Phase 2.2 plan §"Constraint-лист"):
    ///
    ///   1. Top-level fields are a strict whitelist — extras rejected.
    ///   2. `Flags`, if present, must be 0.
    ///   3. `SignerListID`, if present, must be 0.
    ///   4. `Sequence` and `Fee` present; `Fee` ≥ 12000 drops (multisig
    ///      minimum per XRPL spec — `12 drops × (1 + N_signers)`, and
    ///      we never sign with N=0).
    ///   5. `SignerEntries` is a JSON array of length 3..=8.
    ///   6. Each entry is `{"SignerEntry": {"Account": <r-address>,
    ///      "SignerWeight": 1}}` — exact key set, weight equals 1.
    ///   7. Each `Account` decodes as a valid XRPL r-address (base58check
    ///      with the XRPL alphabet, 20-byte AccountID).
    ///   8. No duplicate `Account` across entries.
    ///   9. `SignerQuorum` ∈ `[2, len(SignerEntries)]`.
    ///
    /// Equal-weight (rule 6) reduces the quorum-math footgun surface to
    /// zero — `sum(weights) == N_entries` always, so condition (9)
    /// implies the XRPL semantic `quorum ≤ sum(weights)`.
    fn validate_signerlist_set_specific(
        tx_obj: &serde_json::Map<String, serde_json::Value>,
        _escrow: &str,
    ) -> Result<(), String> {
        // (1) Top-level whitelist. NetworkID/LastLedgerSequence are
        // optional XRPL hygiene fields the operator may set. Memos
        // intentionally NOT in the whitelist — governance txs do not
        // benefit from memos and disallowing one more field shrinks
        // mutator surface.
        const ALLOWED_TOP_LEVEL: &[&str] = &[
            "Account",
            "TransactionType",
            "Sequence",
            "Fee",
            "SigningPubKey",
            "SignerQuorum",
            "SignerEntries",
            "Flags",
            "SignerListID",
            "LastLedgerSequence",
            "NetworkID",
        ];
        for key in tx_obj.keys() {
            if !ALLOWED_TOP_LEVEL.contains(&key.as_str()) {
                return Err(format!("disallowed top-level field: {key}"));
            }
        }

        // (2) Flags
        if let Some(flags) = tx_obj.get("Flags") {
            let f = flags
                .as_u64()
                .ok_or_else(|| "Flags is not an integer".to_string())?;
            if f != 0 {
                return Err(format!("Flags must be 0, got {f}"));
            }
        }

        // (3) SignerListID
        if let Some(slid) = tx_obj.get("SignerListID") {
            let s = slid
                .as_u64()
                .ok_or_else(|| "SignerListID is not an integer".to_string())?;
            if s != 0 {
                return Err(format!("SignerListID must be 0, got {s}"));
            }
        }

        // (4) Sequence + Fee
        let _sequence = tx_obj
            .get("Sequence")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| "missing or non-integer Sequence".to_string())?;
        let fee_str = tx_obj
            .get("Fee")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "missing Fee (must be string-of-drops)".to_string())?;
        let fee: u64 = fee_str
            .parse()
            .map_err(|_| format!("Fee is not numeric: {fee_str}"))?;
        const MULTISIG_FEE_MIN_DROPS: u64 = 12000;
        if fee < MULTISIG_FEE_MIN_DROPS {
            return Err(format!(
                "Fee {fee} below multisig minimum {MULTISIG_FEE_MIN_DROPS}"
            ));
        }
        // A governance tx pays a fixed fee; the enclave refuses
        // above the same bound, this only refuses earlier.
        const SIGNERLIST_FEE_MAX_DROPS: u64 = 20000;
        if fee > SIGNERLIST_FEE_MAX_DROPS {
            return Err(format!(
                "Fee {fee} above the SignerListSet maximum {SIGNERLIST_FEE_MAX_DROPS}"
            ));
        }
        // ...and a SignerListSet is signed only with a ledger bound, so it cannot be kept for later
        match tx_obj.get("LastLedgerSequence").and_then(|v| v.as_u64()) {
            Some(l) if l > 0 => {}
            _ => return Err("missing or zero LastLedgerSequence".to_string()),
        }

        // (5) SignerEntries shape
        let entries = tx_obj
            .get("SignerEntries")
            .and_then(|v| v.as_array())
            .ok_or_else(|| "missing or non-array SignerEntries".to_string())?;
        if !(3..=8).contains(&entries.len()) {
            return Err(format!(
                "SignerEntries length {} outside allowed [3,8]",
                entries.len()
            ));
        }

        // (6+7+8) Per-entry shape, weight, address validation, dedup.
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        for (i, entry_outer) in entries.iter().enumerate() {
            let outer_obj = entry_outer
                .as_object()
                .ok_or_else(|| format!("SignerEntries[{i}] is not an object"))?;
            // Outer wrapper must be exactly {"SignerEntry": ...}
            let entry_keys: Vec<&String> = outer_obj.keys().collect();
            if entry_keys.len() != 1 || entry_keys[0] != "SignerEntry" {
                return Err(format!(
                    "SignerEntries[{i}] must wrap a single \"SignerEntry\" key, got {entry_keys:?}"
                ));
            }
            let entry = outer_obj["SignerEntry"]
                .as_object()
                .ok_or_else(|| format!("SignerEntries[{i}].SignerEntry is not an object"))?;
            // Inner exact key set
            const INNER_KEYS: &[&str] = &["Account", "SignerWeight"];
            for k in entry.keys() {
                if !INNER_KEYS.contains(&k.as_str()) {
                    return Err(format!(
                        "SignerEntries[{i}].SignerEntry: disallowed field {k}"
                    ));
                }
            }
            for k in INNER_KEYS {
                if !entry.contains_key(*k) {
                    return Err(format!("SignerEntries[{i}].SignerEntry: missing {k}"));
                }
            }
            let acct = entry["Account"]
                .as_str()
                .ok_or_else(|| format!("SignerEntries[{i}].Account is not a string"))?;
            // (7) Address validation
            crate::xrpl_signer::decode_xrpl_address(acct).map_err(|e| {
                format!("SignerEntries[{i}].Account invalid r-address ({acct}): {e}")
            })?;
            // (8) Dedup
            if !seen.insert(acct.to_string()) {
                return Err(format!("duplicate SignerEntries[{i}].Account: {acct}"));
            }
            // (6) Weight == 1
            let weight = entry["SignerWeight"]
                .as_u64()
                .ok_or_else(|| format!("SignerEntries[{i}].SignerWeight is not an integer"))?;
            if weight != 1 {
                return Err(format!(
                    "SignerEntries[{i}].SignerWeight must be 1 (equal-weight), got {weight}"
                ));
            }
        }

        // (9) SignerQuorum range
        let quorum = tx_obj
            .get("SignerQuorum")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| "missing or non-integer SignerQuorum".to_string())?;
        let n = entries.len() as u64;
        if !(2..=n).contains(&quorum) {
            return Err(format!("SignerQuorum {quorum} outside allowed [2, {n}]"));
        }

        Ok(())
    }

    /// Handle an incoming signing request: sign with local enclave if we own the address.
    /// REQ-8 PRG-2 part 3/4: receiver-side handler for Path A delegation
    /// signing requests. Re-derives the canonical message hash LOCALLY
    /// from the carried bytes (X-C1 parity with handle_signing_request),
    /// then routes to the local enclave's `/pool/sign` to obtain the
    /// per-operator-key signature.
    ///
    /// Hash construction (REQ-7 amendment 2026-05-07 (b)):
    ///   message_hash = SHA-256(
    ///     "PATHA_DELEGATION_v1"  // 19 ASCII bytes, no terminator
    ///     || mrenclave_new (32)
    ///     || ceremony_nonce (32)
    ///   )
    ///
    /// The domain separator + raw bytes ensure the operator's per-key
    /// signature CANNOT be replayed as an XRPL transaction or any other
    /// context — distinct from XRPL's TXN/SMT/STX prefixes.
    async fn handle_path_a_delegation_request(
        local_signer: &LocalSigner,
        request_id: &str,
        mrenclave_new: &[u8; 32],
        ceremony_nonce: &[u8; 32],
    ) -> SigningMessage {
        // β4 Thread A site D (RESP-β4 AC-β4-A2): the ENCLAVE re-derives the
        // delegation cover SHA-256("PATHA_DELEGATION_v1" || mrenclave_new ||
        // ceremony_nonce) from these raw bytes. We no longer compute a hash here
        // and hand it to a bare signing oracle — that oracle now REFUSES the
        // escrow-role key. X-C1's "never trust a hash on the wire" is therefore
        // enforced inside the enclave, not merely re-derived by the (untrusted)
        // orchestrator.
        let http = match crate::http_helpers::loopback_http_client(Duration::from_secs(15)) {
            Ok(c) => c,
            Err(e) => {
                return SigningMessage::Response {
                    request_id: request_id.to_string(),
                    signer_xrpl_address: local_signer.xrpl_address.clone(),
                    der_signature: None,
                    compressed_pubkey: None,
                    error: Some(format!("http client: {e}")),
                };
            }
        };

        let sign_url = format!("{}/pool/sign/patha-delegation", local_signer.enclave_url);
        let resp = http
            .post(&sign_url)
            .json(&serde_json::json!({
                "from": local_signer.address,
                "session_key": local_signer.session_key_hex(),
                "mrenclave_new": hex::encode(mrenclave_new),
                "ceremony_nonce": hex::encode(ceremony_nonce),
            }))
            .send()
            .await;

        let resp = match resp {
            Ok(r) => r,
            Err(e) => {
                return SigningMessage::Response {
                    request_id: request_id.to_string(),
                    signer_xrpl_address: local_signer.xrpl_address.clone(),
                    der_signature: None,
                    compressed_pubkey: None,
                    error: Some(format!("enclave request: {e}")),
                };
            }
        };

        let body: serde_json::Value = match resp.json().await {
            Ok(v) => v,
            Err(e) => {
                return SigningMessage::Response {
                    request_id: request_id.to_string(),
                    signer_xrpl_address: local_signer.xrpl_address.clone(),
                    der_signature: None,
                    compressed_pubkey: None,
                    error: Some(format!("enclave response parse: {e}")),
                };
            }
        };

        if body["status"].as_str() != Some("success") {
            return SigningMessage::Response {
                request_id: request_id.to_string(),
                signer_xrpl_address: local_signer.xrpl_address.clone(),
                der_signature: None,
                compressed_pubkey: None,
                error: Some(format!("enclave: {}", body.get("message").unwrap_or(&body))),
            };
        }

        let r_hex = body["signature"]["r"].as_str().unwrap_or("");
        let s_hex = body["signature"]["s"].as_str().unwrap_or("");
        let r_bytes = hex::decode(r_hex).unwrap_or_default();
        let s_bytes = hex::decode(s_hex).unwrap_or_default();
        let der = crate::xrpl_signer::der_encode_signature(&r_bytes, &s_bytes);

        SigningMessage::Response {
            request_id: request_id.to_string(),
            signer_xrpl_address: local_signer.xrpl_address.clone(),
            der_signature: Some(hex::encode_upper(&der)),
            compressed_pubkey: Some(local_signer.compressed_pubkey.clone()),
            error: None,
        }
    }

    /// β1: sign an off-chain membership-epoch transition locally. X-C1: the
    /// `message_hash` is RE-DERIVED here from the full proposed set + quorum +
    /// chain-link carried on the wire — never trusted as a hash. The local pool
    /// key signs the same 32-byte digest `ecall_seal_membership_epoch` will
    /// reconstruct and verify the collected bundle against.
    #[allow(clippy::too_many_arguments)]
    async fn handle_membership_epoch_request(
        local_signer: &LocalSigner,
        request_id: &str,
        escrow: &[u8; 20],
        proposed_epoch: u64,
        prev_epoch_hash: &[u8; 32],
        new_signers: &[crate::membership_canonical::SignerEntry],
        new_quorum: u32,
        op: u8,
        new_member_mrenclave: &[u8; 32],
        descriptor_sigs: &[u8],
    ) -> SigningMessage {
        // β4 Thread A site C (RESP-β4 AC-β4-A2): the ENCLAVE re-derives the
        // domain-separated consent hash itself (compute_membership_message_hash
        // over compute_set_hash) from the structured fields below. We no longer
        // compute a digest here and hand it to a bare signing oracle — that oracle
        // now REFUSES the escrow-role key. X-C1's "never trust a hash on the wire"
        // is thus enforced inside the enclave, not merely re-derived by the
        // (untrusted) orchestrator.
        //
        // `signers` goes as a JSON array of {account_id, weight} — identical to the
        // seal-epoch body — and the enclave server packs it via pack_signers(), so
        // the sealed_signer_entry_t layout never crosses the language boundary.
        let signers_json: Vec<serde_json::Value> = new_signers
            .iter()
            .map(|s| {
                serde_json::json!({
                    "account_id": hex::encode(s.account_id),
                    "weight": s.weight,
                })
            })
            .collect();

        let http = match crate::http_helpers::loopback_http_client(Duration::from_secs(15)) {
            Ok(c) => c,
            Err(e) => {
                return Self::membership_sign_error(
                    local_signer,
                    request_id,
                    format!("http client: {e}"),
                )
            }
        };

        let sign_url = format!("{}/admin/signerlist/sign-consent", local_signer.enclave_url);
        let resp = http
            .post(&sign_url)
            .json(&serde_json::json!({
                "from": local_signer.address,
                "session_key": local_signer.session_key_hex(),
                "escrow_account_id": hex::encode(escrow),
                "signers": signers_json,
                "quorum_threshold": new_quorum,
                "proposed_epoch": proposed_epoch,
                "prev_epoch_hash": hex::encode(prev_epoch_hash),
                "op": op,
                "new_member_mrenclave": hex::encode(new_member_mrenclave),
                "descriptor_sigs": hex::encode(descriptor_sigs),
            }))
            .send()
            .await;

        let resp = match resp {
            Ok(r) => r,
            Err(e) => {
                return Self::membership_sign_error(
                    local_signer,
                    request_id,
                    format!("enclave request: {e}"),
                )
            }
        };
        let body: serde_json::Value = match resp.json().await {
            Ok(v) => v,
            Err(e) => {
                return Self::membership_sign_error(
                    local_signer,
                    request_id,
                    format!("enclave response parse: {e}"),
                )
            }
        };
        if body["status"].as_str() != Some("success") {
            return Self::membership_sign_error(
                local_signer,
                request_id,
                format!("enclave: {}", body.get("message").unwrap_or(&body)),
            );
        }

        let r_hex = body["signature"]["r"].as_str().unwrap_or("");
        let s_hex = body["signature"]["s"].as_str().unwrap_or("");
        let r_bytes = hex::decode(r_hex).unwrap_or_default();
        let s_bytes = hex::decode(s_hex).unwrap_or_default();
        let der = crate::xrpl_signer::der_encode_signature(&r_bytes, &s_bytes);

        SigningMessage::Response {
            request_id: request_id.to_string(),
            signer_xrpl_address: local_signer.xrpl_address.clone(),
            der_signature: Some(hex::encode_upper(&der)),
            compressed_pubkey: Some(local_signer.compressed_pubkey.clone()),
            error: None,
        }
    }

    /// β4 Thread B: sign a governance operation or a reproducible-build
    /// attestation on the LOCAL enclave's typed route. Which route (and which
    /// body) is selected by `kind`; the enclave re-derives the domain-separated
    /// message from these structured fields, so nothing is trusted from the wire.
    /// Reuses `membership_sign_error` — the Response shape is identical.
    #[allow(clippy::too_many_arguments)]
    async fn handle_mrenclave_governance_request(
        local_signer: &LocalSigner,
        request_id: &str,
        kind: MrenclaveSignKind,
        mrenclave: &[u8; 32],
        op: u8,
        proposed_epoch: u64,
        prev_allowlist_hash: &[u8; 32],
    ) -> SigningMessage {
        let http = match crate::http_helpers::loopback_http_client(Duration::from_secs(15)) {
            Ok(c) => c,
            Err(e) => {
                return Self::membership_sign_error(
                    local_signer,
                    request_id,
                    format!("http client: {e}"),
                )
            }
        };

        let (path, body) = match kind {
            MrenclaveSignKind::Governance => (
                "/admin/mrenclaves/sign-governance",
                serde_json::json!({
                    "from": local_signer.address,
                    "session_key": local_signer.session_key_hex(),
                    "op": op,
                    "mrenclave": hex::encode(mrenclave),
                    "proposed_epoch": proposed_epoch,
                    "prev_allowlist_hash": hex::encode(prev_allowlist_hash),
                }),
            ),
            MrenclaveSignKind::Repro => (
                "/admin/mrenclaves/sign-repro-proof",
                serde_json::json!({
                    "from": local_signer.address,
                    "session_key": local_signer.session_key_hex(),
                    "mrenclave": hex::encode(mrenclave),
                }),
            ),
        };

        let sign_url = format!("{}{}", local_signer.enclave_url, path);
        let resp = match http.post(&sign_url).json(&body).send().await {
            Ok(r) => r,
            Err(e) => {
                return Self::membership_sign_error(
                    local_signer,
                    request_id,
                    format!("enclave request: {e}"),
                )
            }
        };
        let body: serde_json::Value = match resp.json().await {
            Ok(v) => v,
            Err(e) => {
                return Self::membership_sign_error(
                    local_signer,
                    request_id,
                    format!("enclave response parse: {e}"),
                )
            }
        };
        if body["status"].as_str() != Some("success") {
            return Self::membership_sign_error(
                local_signer,
                request_id,
                format!("enclave: {}", body.get("message").unwrap_or(&body)),
            );
        }

        let r_hex = body["signature"]["r"].as_str().unwrap_or("");
        let s_hex = body["signature"]["s"].as_str().unwrap_or("");
        let r_bytes = hex::decode(r_hex).unwrap_or_default();
        let s_bytes = hex::decode(s_hex).unwrap_or_default();
        let der = crate::xrpl_signer::der_encode_signature(&r_bytes, &s_bytes);
        SigningMessage::Response {
            request_id: request_id.to_string(),
            signer_xrpl_address: local_signer.xrpl_address.clone(),
            der_signature: Some(hex::encode_upper(&der)),
            compressed_pubkey: Some(local_signer.compressed_pubkey.clone()),
            error: None,
        }
    }

    /// #131 sweep Finding 2 — answer a READ-ONLY status query with the §6 record
    /// this node's own enclave holds. Reads nothing from the request but its id:
    /// there is no proposal to validate, and nothing here can change state.
    async fn handle_unl_status_request(
        local_signer: &LocalSigner,
        request_id: &str,
    ) -> SigningMessage {
        let root = crate::unl_policy::enclave_root_from_v1(&local_signer.enclave_url);
        match crate::unl_policy::read_record(&root).await {
            Ok(r) => SigningMessage::UnlStatusResponse {
                request_id: request_id.to_string(),
                signer_xrpl_address: local_signer.xrpl_address.clone(),
                unl_epoch: r.unl_epoch,
                digest_hex: hex::encode(r.digest),
                pinned_ledger_seq: r.pinned_ledger_seq,
                live_validators: r.live_validators,
                error: None,
            },
            // A node that cannot read its own record must not look like one that
            // agrees, so the failure is reported in place of a status.
            Err(e) => SigningMessage::UnlStatusResponse {
                request_id: request_id.to_string(),
                signer_xrpl_address: local_signer.xrpl_address.clone(),
                unl_epoch: 0,
                digest_hex: String::new(),
                pinned_ledger_seq: 0,
                live_validators: 0,
                error: Some(format!("{e}")),
            },
        }
    }

    /// #131 §6 receiver: endorse a UNL POLICY proposal — but only after checking it.
    ///
    /// ⭐ Q-UNL-4: the freshness anchor is NOT taken on the leader's word. This node reads
    /// ITS OWN validated ledger and refuses unless the proposal is at or below it and within
    /// the accept window; a FUTURE ledger is always refused, which is exactly the case the
    /// anchor exists to prevent. The quorum fraction is checked against the ≥80% floor too,
    /// so this node never even asks its enclave to endorse a weak threshold (the enclave
    /// re-checks both anyway — this is early, honest refusal, not the gate).
    #[allow(clippy::too_many_arguments)]
    async fn handle_unl_policy_request(
        cfg: &NodeCosignerConfig,
        local_signer: &LocalSigner,
        request_id: &str,
        log_domain: bool,
        proposed_epoch: u64,
        prev_unl_hash: &[u8; 32],
        pinned_ledger_seq: u64,
        quorum_num: u32,
        quorum_den: u32,
    ) -> Option<SigningMessage> {
        if let Err(e) = crate::unl_policy::cosigner_accepts(
            &cfg.xrpl_endpoint,
            pinned_ledger_seq,
            quorum_num,
            quorum_den,
        )
        .await
        {
            warn!(req_id = %request_id, "#131 §6 unl-policy: REFUSING to cosign: {e}");
            return Some(Self::membership_sign_error(
                local_signer,
                request_id,
                format!("{e}"),
            ));
        }

        let http = match crate::http_helpers::loopback_http_client(Duration::from_secs(20)) {
            Ok(c) => c,
            Err(e) => {
                return Some(Self::membership_sign_error(
                    local_signer,
                    request_id,
                    format!("http client: {e}"),
                ))
            }
        };
        if log_domain {
            let p = crate::log_entry::UnlPolicy {
                epoch: proposed_epoch,
                prev_hash: *prev_unl_hash,
                pinned_ledger_seq,
                quorum_num,
                quorum_den,
            };
            return Some(Self::sign_log_unl_policy(&http, local_signer, request_id, &p).await);
        }
        // NOTE: the enclave RE-DERIVES the policy hash from these fields — we never send a
        // digest for it to sign.
        // NOTE: `enclave_url` already ends in `/v1` (signers_config), so paths are appended
        // WITHOUT re-adding it — the same trap the membership_http admin paths document.
        let url = format!("{}/admin/unl/sign-policy", local_signer.enclave_url);
        let body = serde_json::json!({
            "account_id": local_signer.address,
            "session_key": local_signer.session_key_hex(),
            "proposed_epoch": proposed_epoch,
            "prev_unl_hash": hex::encode(prev_unl_hash),
            "pinned_ledger_seq": pinned_ledger_seq,
            "quorum_num": quorum_num,
            "quorum_den": quorum_den,
        });
        let rbody: serde_json::Value = match http.post(&url).json(&body).send().await {
            Ok(r) => match r.json().await {
                Ok(v) => v,
                Err(e) => {
                    return Some(Self::membership_sign_error(
                        local_signer,
                        request_id,
                        format!("enclave response parse: {e}"),
                    ))
                }
            },
            Err(e) => {
                return Some(Self::membership_sign_error(
                    local_signer,
                    request_id,
                    format!("enclave request: {e}"),
                ))
            }
        };
        if rbody["status"].as_str() != Some("success") {
            // Log it: an error Response is invisible to the leader (the collector skips
            // them), so a local failure surfaces only as "no operator endorsed" 30s later.
            warn!(req_id = %request_id, url = %url,
                  "#131 §6 unl-policy: enclave refused to cosign: {rbody}");
            return Some(Self::membership_sign_error(
                local_signer,
                request_id,
                format!("enclave: {}", rbody.get("message").unwrap_or(&rbody)),
            ));
        }
        let r_hex = rbody["signature"]["r"].as_str().unwrap_or("");
        let s_hex = rbody["signature"]["s"].as_str().unwrap_or("");
        let v = rbody["signature"]["v"].as_u64().unwrap_or(0) as u8;
        // Self-validating: recover against the hash WE re-derive. A divergent proposal
        // (different numbers than the enclave signed) fails recovery and contributes nothing.
        let hash = crate::unl_policy::unl_policy_message_hash(
            proposed_epoch,
            prev_unl_hash,
            pinned_ledger_seq,
            quorum_num,
            quorum_den,
        );
        let (pk, der) =
            match crate::reserves_baseline::recover_pubkey_and_der(r_hex, s_hex, v, &hash) {
                Ok(t) => t,
                Err(e) => {
                    return Some(Self::membership_sign_error(
                        local_signer,
                        request_id,
                        format!("pubkey recovery failed: {e}"),
                    ))
                }
            };
        Some(SigningMessage::Response {
            request_id: request_id.to_string(),
            signer_xrpl_address: local_signer.xrpl_address.clone(),
            der_signature: Some(hex::encode_upper(&der)),
            compressed_pubkey: Some(hex::encode(&pk)),
            error: None,
        })
    }

    /// #225 E2 receiver: this member's log-domain signature over the proposed policy. Its enclave
    /// signs only the next step of ITS OWN log trust section (`perp_log_trust_policy_extends`), over
    /// the hash it derives itself; the answer is checked here against the same hash re-derived from the
    /// fields, so a signature over anything else never reaches the leader's bundle.
    async fn sign_log_unl_policy(
        http: &reqwest::Client,
        local_signer: &LocalSigner,
        request_id: &str,
        p: &crate::log_entry::UnlPolicy,
    ) -> SigningMessage {
        let err = |m: String| Self::membership_sign_error(local_signer, request_id, m);
        let url = format!("{}/perp/log/sign_unl_policy", local_signer.enclave_url);
        let body = serde_json::json!({
            "account_id": local_signer.address,
            "session_key": local_signer.session_key_hex(),
            "epoch": p.epoch,
            "prev_hash": hex::encode(p.prev_hash),
            "pinned_ledger_seq": p.pinned_ledger_seq,
            "quorum_num": p.quorum_num,
            "quorum_den": p.quorum_den,
        });
        let v: serde_json::Value = match http.post(&url).json(&body).send().await {
            Ok(r) => match r.json().await {
                Ok(v) => v,
                Err(e) => return err(format!("enclave response parse: {e}")),
            },
            Err(e) => return err(format!("enclave request: {e}")),
        };
        if v["status"].as_str() != Some("success") {
            warn!(req_id = %request_id, "#225 E2: this enclave refused the log-domain policy: {v}");
            return err(format!("enclave: {v}"));
        }
        let entry = match v["sig"].as_str().and_then(|h| hex::decode(h).ok()) {
            Some(b) => b,
            None => return err("enclave answer has no sig".into()),
        };
        match crate::unl_e2::member_sig_ok(&entry, p) {
            Ok((pk, der)) => SigningMessage::Response {
                request_id: request_id.to_string(),
                signer_xrpl_address: local_signer.xrpl_address.clone(),
                der_signature: Some(hex::encode_upper(&der)),
                compressed_pubkey: Some(hex::encode(pk)),
                error: None,
            },
            Err(e) => err(format!("{e:#}")),
        }
    }

    /// #131 AC-BASE-2″ P2-c receiver: SPV-verify the leader's ONE proof on the LOCAL
    /// enclave and cosign the figure IT derives. Unlike the baseline receiver there is NO
    /// re-query — the independence is the on-chain validator quorum inside the proof, and
    /// escrow/issuer are pinned in-enclave (nothing from the wire is trusted but the proof
    /// bytes, which the enclave verifies). The enclave echoes the exact message-hash inputs
    /// so we reproduce the hash + recover the pubkey with NO host-side SPV parse. Any local
    /// failure returns an error `Response` (the collector ignores `error: Some`).
    async fn handle_spv_baseline_request(
        local_signer: &LocalSigner,
        request_id: &str,
        proof_blob_hex: &str,
        excluded_hex: &[String],
    ) -> Option<SigningMessage> {
        // Must exceed the in-enclave SPV verify (see the collector's window); 25s cut the
        // cosign off before it could answer, so the leader saw silence, not a refusal.
        let http = match crate::http_helpers::loopback_http_client(Duration::from_secs(120)) {
            Ok(c) => c,
            Err(e) => {
                return Some(Self::membership_sign_error(
                    local_signer,
                    request_id,
                    format!("http client: {e}"),
                ))
            }
        };
        let cosign_url = format!("{}/perp/reserves-spv/cosign", local_signer.enclave_url);
        let body = serde_json::json!({
            "account_id": local_signer.address,
            "session_key": local_signer.session_key_hex(),
            "proof_blob": proof_blob_hex,
            "excluded_account_ids": excluded_hex,
        });
        let started = std::time::Instant::now();
        let resp = match http.post(&cosign_url).json(&body).send().await {
            Ok(r) => r,
            Err(e) => {
                return Some(Self::membership_sign_error(
                    local_signer,
                    request_id,
                    format!("enclave request: {e}"),
                ))
            }
        };
        let rtext = match resp.text().await {
            Ok(t) => t,
            Err(e) => {
                return Some(Self::membership_sign_error(
                    local_signer,
                    request_id,
                    format!("enclave response read: {e}"),
                ))
            }
        };
        // The enclave's civetweb wraps error bodies as "Error NNN: <reason>\n{json}" with
        // content-type text/plain, which serde refuses — so an enclave refusal used to surface
        // as a generic "parse" error and the real reason was swallowed. Parse from the first
        // '{' so the enclave's own message (e.g. an SPV quorum/sig/ledger refusal) is preserved.
        let json_slice = rtext
            .find('{')
            .map(|i| &rtext[i..])
            .unwrap_or(rtext.as_str());
        let rbody: serde_json::Value = match serde_json::from_str(json_slice) {
            Ok(v) => v,
            Err(e) => {
                let raw: String = rtext.chars().take(240).collect();
                return Some(Self::membership_sign_error(
                    local_signer,
                    request_id,
                    format!("enclave response parse: {e}; raw={raw}"),
                ));
            }
        };
        tracing::info!(
            elapsed_ms = started.elapsed().as_millis() as u64,
            "#131 SPV cosign: local enclave verify finished"
        );
        if rbody["status"].as_str() != Some("success") {
            return Some(Self::membership_sign_error(
                local_signer,
                request_id,
                format!("enclave: {}", rbody.get("message").unwrap_or(&rbody)),
            ));
        }
        // Reproduce the hash from the enclave-echoed inputs, then recover (pubkey, DER). A
        // wrong echoed field ⇒ recovery fails ⇒ this node contributes nothing (fail-safe).
        let r_hex = rbody["signature"]["r"].as_str().unwrap_or("");
        let s_hex = rbody["signature"]["s"].as_str().unwrap_or("");
        let v = rbody["signature"]["v"].as_u64().unwrap_or(0) as u8;
        let hash = match crate::reserves_baseline::spv_hash_from_cosign_reply(&rbody) {
            Ok(h) => h,
            Err(e) => {
                return Some(Self::membership_sign_error(
                    local_signer,
                    request_id,
                    format!("bad cosign figures: {e}"),
                ))
            }
        };
        let (pk, der) =
            match crate::reserves_baseline::recover_pubkey_and_der(r_hex, s_hex, v, &hash) {
                Ok(t) => t,
                Err(e) => {
                    return Some(Self::membership_sign_error(
                        local_signer,
                        request_id,
                        format!("pubkey recovery failed: {e}"),
                    ))
                }
            };
        Some(SigningMessage::Response {
            request_id: request_id.to_string(),
            signer_xrpl_address: local_signer.xrpl_address.clone(),
            der_signature: Some(hex::encode_upper(&der)),
            compressed_pubkey: Some(hex::encode(&pk)),
            error: None,
        })
    }

    /// Uniform error `Response` for the β1 membership signing path.
    fn membership_sign_error(
        local_signer: &LocalSigner,
        request_id: &str,
        msg: String,
    ) -> SigningMessage {
        SigningMessage::Response {
            request_id: request_id.to_string(),
            signer_xrpl_address: local_signer.xrpl_address.clone(),
            der_signature: None,
            compressed_pubkey: None,
            error: Some(msg),
        }
    }

    /// β3.2b: apply a `MembershipApply` broadcast to THIS node's LOCAL enclave
    /// (the enclaves are loopback-only). Reuses the audited HTTP adapters pointed
    /// at localhost. The ack is a `Response` with `error: None` on success (the
    /// apply collector treats `error.is_none()` as applied; distinct from the
    /// bundle collector which reads `der_signature`).
    async fn handle_membership_apply(
        local_signer: &LocalSigner,
        request_id: &str,
        payload: &MembershipApplyPayload,
    ) -> SigningMessage {
        use crate::membership_canonical::SignerEntry;
        use crate::membership_coordinator::{
            prepare_statement, EpochSealSink, GenesisBootstrapSink,
        };
        use crate::membership_http::{HttpEpochSealSink, HttpProjectionConfirmer};
        use crate::membership_projection::ProjectionConfirmer;

        // local enclave admin base. local_signer.enclave_url ends in "/v1"; the
        // membership_http paths re-add "/v1", so strip it to the bare base.
        let base = local_signer
            .enclave_url
            .trim_end_matches('/')
            .trim_end_matches("/v1")
            .trim_end_matches('/')
            .to_string();
        // X-C1 defense-in-depth: apply ONLY ever targets THIS node's loopback
        // enclave. A non-loopback base means a misconfigured local_signer — fail
        // closed rather than POST a seal/confirm to a remote enclave.
        if let Err(e) = crate::http_helpers::ensure_loopback_url(&base) {
            return Self::membership_sign_error(
                local_signer,
                request_id,
                format!("apply: non-loopback enclave base: {e}"),
            );
        }
        let client = match crate::http_helpers::loopback_http_client(Duration::from_secs(30)) {
            Ok(c) => c,
            Err(e) => {
                return Self::membership_sign_error(
                    local_signer,
                    request_id,
                    format!("http client: {e}"),
                )
            }
        };

        let result: anyhow::Result<()> = match payload {
            MembershipApplyPayload::Seal {
                escrow_hex,
                proposed_epoch,
                prev_epoch_hash_hex,
                new_signers,
                new_quorum,
                quorum_bundle_hex,
                desc_op,
                desc_member_hex,
                descriptor_sigs_hex,
                // attesting_* is a retention convenience persisted at the call
                // site (persist_retention_if_membership); the seal ecall re-uses
                // this node's own sealed set as attesting, so it's unused here.
                ..
            } => {
                let escrow = match decode_20(escrow_hex) {
                    Some(a) => a,
                    None => {
                        return Self::membership_sign_error(
                            local_signer,
                            request_id,
                            "apply.seal: bad escrow_hex".into(),
                        )
                    }
                };
                let prev = match decode_32(prev_epoch_hash_hex) {
                    Some(a) => a,
                    None => {
                        return Self::membership_sign_error(
                            local_signer,
                            request_id,
                            "apply.seal: bad prev_epoch_hash_hex".into(),
                        )
                    }
                };
                let mut signers = Vec::with_capacity(new_signers.len());
                for s in new_signers {
                    match decode_20(&s.account_id_hex) {
                        Some(account_id) => signers.push(SignerEntry {
                            account_id,
                            weight: s.weight,
                        }),
                        None => {
                            return Self::membership_sign_error(
                                local_signer,
                                request_id,
                                "apply.seal: bad signer account_id_hex".into(),
                            )
                        }
                    }
                }
                let bundle = match hex::decode(quorum_bundle_hex) {
                    Ok(b) => b,
                    Err(_) => {
                        return Self::membership_sign_error(
                            local_signer,
                            request_id,
                            "apply.seal: bad quorum_bundle_hex".into(),
                        )
                    }
                };
                // Reconstruct the statement (proposed = current+1 ⇒ current =
                // proposed-1, current_digest = prev_epoch_hash).
                let statement = match prepare_statement(
                    escrow,
                    proposed_epoch.saturating_sub(1),
                    prev,
                    signers,
                    *new_quorum,
                    // the transition's governance descriptor: the enclave checks it on the seal
                    // too (a quorum of members alone cannot rotate custody); a malformed member is
                    // all-zero, which the enclave refuses for ADD
                    *desc_op,
                    decode_32(desc_member_hex).unwrap_or([0u8; 32]),
                    hex::decode(descriptor_sigs_hex).unwrap_or_default(),
                ) {
                    Ok(s) => s,
                    Err(e) => {
                        return Self::membership_sign_error(
                            local_signer,
                            request_id,
                            format!("apply.seal: prepare {e:?}"),
                        )
                    }
                };
                HttpEpochSealSink::new(client)
                    .seal_on_node(&base, &statement, &bundle)
                    .await
            }
            MembershipApplyPayload::Bootstrap {
                escrow_hex,
                epoch,
                prev_epoch_hash_hex,
                signers,
                quorum,
                quorum_bundle_hex,
                descriptor_sigs_hex,
            } => {
                let escrow = match decode_20(escrow_hex) {
                    Some(a) => a,
                    None => {
                        return Self::membership_sign_error(
                            local_signer,
                            request_id,
                            "apply.bootstrap: bad escrow_hex".into(),
                        )
                    }
                };
                let prev = match decode_32(prev_epoch_hash_hex) {
                    Some(a) => a,
                    None => {
                        return Self::membership_sign_error(
                            local_signer,
                            request_id,
                            "apply.bootstrap: bad prev_epoch_hash_hex".into(),
                        )
                    }
                };
                let mut entries = Vec::with_capacity(signers.len());
                for s in signers {
                    match decode_20(&s.account_id_hex) {
                        Some(account_id) => entries.push(SignerEntry {
                            account_id,
                            weight: s.weight,
                        }),
                        None => {
                            return Self::membership_sign_error(
                                local_signer,
                                request_id,
                                "apply.bootstrap: bad signer account_id_hex".into(),
                            )
                        }
                    }
                }
                let bundle = match hex::decode(quorum_bundle_hex) {
                    Ok(b) => b,
                    Err(_) => {
                        return Self::membership_sign_error(
                            local_signer,
                            request_id,
                            "apply.bootstrap: bad quorum_bundle hex".into(),
                        )
                    }
                };
                // X-C1: re-derive the statement LOCALLY from the carried fields
                // (same discipline as the seal arm) — the founding epoch is 1, so
                // current_epoch = epoch-1 = 0 and current_digest = prev (zero).
                let statement = match prepare_statement(
                    escrow,
                    epoch.saturating_sub(1),
                    prev,
                    entries,
                    *quorum,
                    // the founding SET descriptor travels to the enclave, which verifies it
                    crate::membership_coordinator::MEMBERSHIP_DESC_OP_SET,
                    [0u8; 32],
                    hex::decode(descriptor_sigs_hex).unwrap_or_default(),
                ) {
                    Ok(s) => s,
                    Err(e) => {
                        return Self::membership_sign_error(
                            local_signer,
                            request_id,
                            format!("apply.bootstrap: prepare {e:?}"),
                        )
                    }
                };
                crate::membership_http::HttpGenesisBootstrapSink::new(client)
                    .bootstrap_on_node(&base, &statement, &bundle)
                    .await
            }
            MembershipApplyPayload::GovernMrenclave {
                op_code,
                mrenclave_hex,
                escrow_hex,
                proposed_epoch,
                prev_allowlist_hash_hex,
                quorum_bundle_hex,
                repro_bundle_hex,
                descriptor_sigs_hex,
            } => {
                let mrenclave = match decode_32(mrenclave_hex) {
                    Some(a) => a,
                    None => {
                        return Self::membership_sign_error(
                            local_signer,
                            request_id,
                            "apply.govern: bad mrenclave_hex".into(),
                        )
                    }
                };
                let escrow = match decode_20(escrow_hex) {
                    Some(a) => a,
                    None => {
                        return Self::membership_sign_error(
                            local_signer,
                            request_id,
                            "apply.govern: bad escrow_hex".into(),
                        )
                    }
                };
                let prev = match decode_32(prev_allowlist_hash_hex) {
                    Some(a) => a,
                    None => {
                        return Self::membership_sign_error(
                            local_signer,
                            request_id,
                            "apply.govern: bad prev_allowlist_hash_hex".into(),
                        )
                    }
                };
                let quorum_bundle = match hex::decode(quorum_bundle_hex) {
                    Ok(b) => b,
                    Err(_) => {
                        return Self::membership_sign_error(
                            local_signer,
                            request_id,
                            "apply.govern: bad quorum_bundle hex".into(),
                        )
                    }
                };
                let repro_bundle = match hex::decode(repro_bundle_hex) {
                    Ok(b) => b,
                    Err(_) => {
                        return Self::membership_sign_error(
                            local_signer,
                            request_id,
                            "apply.govern: bad repro_bundle hex".into(),
                        )
                    }
                };
                let descriptor_sigs = match hex::decode(descriptor_sigs_hex) {
                    Ok(b) => b,
                    Err(_) => {
                        return Self::membership_sign_error(
                            local_signer,
                            request_id,
                            "apply.govern: bad descriptor_sigs hex".into(),
                        )
                    }
                };
                let govop = crate::mrenclave_governance::GovernanceOp {
                    op: *op_code,
                    mrenclave,
                    escrow,
                    proposed_epoch: *proposed_epoch,
                    prev_allowlist_hash: prev,
                };
                crate::membership_http::HttpGovernSink::new(client)
                    .govern_on_node(
                        &base,
                        &govop,
                        &quorum_bundle,
                        &repro_bundle,
                        &descriptor_sigs,
                    )
                    .await
            }
            MembershipApplyPayload::Confirm {
                escrow_hex,
                signed_xrpl_tx_blob_hex,
                tx_hash_hex,
                ledger_index,
            } => {
                let escrow = match decode_20(escrow_hex) {
                    Some(a) => a,
                    None => {
                        return Self::membership_sign_error(
                            local_signer,
                            request_id,
                            "apply.confirm: bad escrow_hex".into(),
                        )
                    }
                };
                let tx_hash = match decode_32(tx_hash_hex) {
                    Some(a) => a,
                    None => {
                        return Self::membership_sign_error(
                            local_signer,
                            request_id,
                            "apply.confirm: bad tx_hash_hex".into(),
                        )
                    }
                };
                let blob = match hex::decode(signed_xrpl_tx_blob_hex) {
                    Ok(b) => b,
                    Err(_) => {
                        return Self::membership_sign_error(
                            local_signer,
                            request_id,
                            "apply.confirm: bad blob hex".into(),
                        )
                    }
                };
                HttpProjectionConfirmer::new(client)
                    .record_confirmation(&base, &escrow, &blob, &tx_hash, *ledger_index)
                    .await
            }
            MembershipApplyPayload::UnlPolicy {
                escrow_hex,
                proposed_epoch,
                prev_unl_hash_hex,
                pinned_ledger_seq,
                quorum_num,
                quorum_den,
                quorum_bundle_hex,
                descriptor_sigs_hex,
            } => {
                // The enclave re-derives the policy hash from these fields and re-verifies
                // the quorum bundle against its OWN sealed SignerList, so nothing here is
                // trusted from the wire — the broadcast only saves every node from having
                // to re-run the collection itself.
                let url = format!("{base}/v1/admin/unl/govern-policy");
                let body = serde_json::json!({
                    "escrow_account_id": escrow_hex,
                    "proposed_epoch": proposed_epoch,
                    "prev_unl_hash": prev_unl_hash_hex,
                    "pinned_ledger_seq": pinned_ledger_seq,
                    "quorum_num": quorum_num,
                    "quorum_den": quorum_den,
                    "quorum_bundle": quorum_bundle_hex,
                    "descriptor_sigs": descriptor_sigs_hex,
                });
                match client.post(&url).json(&body).send().await {
                    Err(e) => Err(anyhow::anyhow!("apply.unl-policy: {e}")),
                    Ok(r) => {
                        let status = r.status();
                        let v: serde_json::Value = r.json().await.unwrap_or_default();
                        if status.is_success() && v["status"].as_str() == Some("success") {
                            Ok(())
                        } else {
                            Err(anyhow::anyhow!(
                                "apply.unl-policy: enclave refused (HTTP {status}): {v}"
                            ))
                        }
                    }
                }
            }
        };

        match result {
            Ok(()) => SigningMessage::Response {
                request_id: request_id.to_string(),
                signer_xrpl_address: local_signer.xrpl_address.clone(),
                der_signature: None,
                compressed_pubkey: None,
                error: None, // ack: applied
            },
            Err(e) => {
                Self::membership_sign_error(local_signer, request_id, format!("apply: {e:#}"))
            }
        }
    }

    /// #131 AC-BASE-2″ P2-c: apply an `SpvBaselineApply` broadcast to THIS node's LOCAL
    /// enclave (loopback-only, X-C1). The enclave RE-VERIFIES the SPV proof + the 2-of-N
    /// bundle in-enclave before sealing — nothing carried on the wire is trusted — so every
    /// node independently re-derives and seals its OWN `reserves_ledger_floor` (the
    /// leader-only apply left validators unsealed → they later failed to arm with -84).
    /// `host_timestamp_ms` is this node's local wall-clock, sourced exactly as the ceremony
    /// driver does; it is NOT part of the cosigned message hash (only the sealed marker's
    /// timestamp), so per-node clocks are safe. The ack is a `Response` with `error: None`
    /// on success — the same shape the apply collector reads — mirroring
    /// `handle_membership_apply`.
    async fn handle_spv_baseline_apply(
        local_signer: &LocalSigner,
        request_id: &str,
        proof_blob_hex: &str,
        bundle_hex: &str,
        fingerprints: &[String],
        excluded_hex: &[String],
    ) -> SigningMessage {
        // PerpClient::new enforces the loopback invariant (O-L4) and fails closed on a
        // non-loopback base, so a misconfigured local_signer can never POST an apply to a
        // remote enclave. local_signer.enclave_url is the `.../v1` base PerpClient expects.
        let perp = match crate::perp_client::PerpClient::new(&local_signer.enclave_url) {
            Ok(p) => p,
            Err(e) => {
                return Self::membership_sign_error(
                    local_signer,
                    request_id,
                    format!("apply.spv-baseline: {e:#}"),
                )
            }
        };
        // Same host-clock source as the ceremony driver (drive_reserves_spv_baseline).
        let host_timestamp_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        match perp
            .reserves_spv_apply(
                proof_blob_hex,
                host_timestamp_ms,
                bundle_hex,
                fingerprints,
                excluded_hex,
            )
            .await
        {
            Ok(_) => SigningMessage::Response {
                request_id: request_id.to_string(),
                signer_xrpl_address: local_signer.xrpl_address.clone(),
                der_signature: None,
                compressed_pubkey: None,
                error: None, // ack: applied + custody floor sealed locally
            },
            Err(e) => Self::membership_sign_error(
                local_signer,
                request_id,
                format!("apply.spv-baseline: {e:#}"),
            ),
        }
    }

    async fn handle_signing_request(
        local_signer: &LocalSigner,
        escrow_xrpl_address: Option<&str>,
        request_id: &str,
        unsigned_tx: &serde_json::Value,
        signer_account_id_hex: &str,
        quorum_bundle: Option<&str>,
        claim: Option<WithdrawalClaim<'_>>,
    ) -> SigningMessage {
        let reject = |msg: String| SigningMessage::Response {
            request_id: request_id.to_string(),
            signer_xrpl_address: local_signer.xrpl_address.clone(),
            der_signature: None,
            compressed_pubkey: None,
            error: Some(msg),
        };

        // The orchestrator-side policy stays as the first line of defence (fail
        // fast, with a precise reason). Its derived hash is no longer sent
        // anywhere: since β4 Thread A the ENCLAVE re-derives the signing hash
        // from the blob below, and the bare hash-signing oracle refuses the
        // escrow-role key outright (AC-β4-A2).
        if let Err(e) = Self::validate_signing_policy(
            local_signer,
            escrow_xrpl_address,
            unsigned_tx,
            signer_account_id_hex,
        ) {
            warn!(req_id = %request_id, error = %format!("{e:#}"), "X-C1: signing request rejected by policy");
            return reject(format!("policy: {e}"));
        }

        // Serialise the transaction exactly as the codec does inside
        // multi_signing_data (for_signing = true). This is the preimage the
        // enclave hashes with the SMT prefix and its OWN AccountID — we send the
        // preimage, never a digest.
        let tx_obj = match unsigned_tx.as_object() {
            Some(o) => o,
            None => return reject("unsigned_tx is not a JSON object".to_string()),
        };
        let mut blob = Vec::new();
        if let Err(e) =
            xrpl_mithril_codec::serializer::serialize_json_object(tx_obj, &mut blob, true)
        {
            return reject(format!("serialise for signing failed: {e:?}"));
        }
        let tx_blob_hex = hex::encode(&blob);

        // Route by transaction type: value and governance are DISTINCT enclave
        // paths (AC-β4-A1), and the governance path additionally requires the β1
        // quorum bundle authorising this membership epoch.
        let tx_type = tx_obj
            .get("TransactionType")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let (sign_path, sign_body) = match tx_type {
            "Payment" => {
                /* Symmetric with the SignerListSet arm below: a request that does not
                 * carry what the enclave needs in order to CHECK is refused here rather
                 * than forwarded to be signed on faith. Before 2026-09-25 this arm
                 * forwarded the blob alone and the enclave signed it — that is the hole
                 * this rejection closes. */
                let Some(WithdrawalClaim {
                    user_id: uid,
                    amount_fp8: amt,
                    auth,
                }) = claim
                else {
                    return reject(
                        "Payment request carries no withdrawal claim (user_id + amount_fp8) —                          the enclave co-sign checks both against its own state and will not                          sign a payment it cannot verify"
                            .to_string(),
                    );
                };
                /* Scope C: nor without the USER's authorisation — the enclave verifies it against
                 * the Payment and signs nothing without it, so a request lacking one is refused
                 * here rather than forwarded to be refused there. */
                let Some(auth) = auth else {
                    return reject(
                        "Payment request carries no user authorisation (user_pubkey, user_sig, \
                         auth_nonce, max_ledger) — the enclave will not sign without it"
                            .to_string(),
                    );
                };
                (
                    "/pool/sign/withdrawal-payment",
                    serde_json::json!({
                        "from": local_signer.address,
                        "session_key": local_signer.session_key_hex(),
                        "user_id": uid,
                        "amount_fp8": amt,
                        "tx_blob": tx_blob_hex,
                        "user_pubkey": auth.user_pubkey,
                        "user_sig": auth.user_sig,
                        "auth_nonce": auth.auth_nonce,
                        "max_ledger": auth.max_ledger,
                    }),
                )
            }
            "SignerListSet" => {
                let Some(bundle) = quorum_bundle else {
                    return reject(
                        "SignerListSet request carries no quorum_bundle — the enclave \
                         governance path requires the β1 bundle for this epoch"
                            .to_string(),
                    );
                };
                (
                    "/pool/sign/governance-signerlistset",
                    serde_json::json!({
                        "from": local_signer.address,
                        "session_key": local_signer.session_key_hex(),
                        "tx_blob": tx_blob_hex,
                        "quorum_bundle": bundle,
                    }),
                )
            }
            other => return reject(format!("disallowed TransactionType: {other}")),
        };
        // O-L4: `local_signer.enclave_url` is loopback (the current
        // node's own enclave). The shared factory carries the self-
        // signed-cert relaxation so every loopback-client site reads
        // the same way.
        let http = match crate::http_helpers::loopback_http_client(Duration::from_secs(15)) {
            Ok(c) => c,
            Err(e) => {
                return SigningMessage::Response {
                    request_id: request_id.to_string(),
                    signer_xrpl_address: local_signer.xrpl_address.clone(),
                    der_signature: None,
                    compressed_pubkey: None,
                    error: Some(format!("http client: {e}")),
                };
            }
        };

        let sign_url = format!("{}{}", local_signer.enclave_url, sign_path);
        let resp = http.post(&sign_url).json(&sign_body).send().await;

        let resp = match resp {
            Ok(r) => r,
            Err(e) => {
                return SigningMessage::Response {
                    request_id: request_id.to_string(),
                    signer_xrpl_address: local_signer.xrpl_address.clone(),
                    der_signature: None,
                    compressed_pubkey: None,
                    error: Some(format!("enclave request: {e}")),
                };
            }
        };

        // Read the TEXT first: the enclave server reports a refusal as an HTTP error whose body
        // is "Error <code>: <reason>\n{json}", which is not JSON. Decoding it as the success
        // shape hid every refusal behind "error decoding response body".
        let http_status = resp.status();
        let text = match resp.text().await {
            Ok(t) => t,
            Err(e) => {
                return SigningMessage::Response {
                    request_id: request_id.to_string(),
                    signer_xrpl_address: local_signer.xrpl_address.clone(),
                    der_signature: None,
                    compressed_pubkey: None,
                    error: Some(format!("enclave response read: {e}")),
                };
            }
        };
        let body: serde_json::Value = match serde_json::from_str(&text) {
            Ok(v) if http_status.is_success() => v,
            _ => {
                let excerpt: String = text.chars().take(300).collect();
                return SigningMessage::Response {
                    request_id: request_id.to_string(),
                    signer_xrpl_address: local_signer.xrpl_address.clone(),
                    der_signature: None,
                    compressed_pubkey: None,
                    error: Some(format!(
                        "enclave HTTP {}: {}",
                        http_status.as_u16(),
                        excerpt.trim()
                    )),
                };
            }
        };

        if body["status"].as_str() != Some("success") {
            return SigningMessage::Response {
                request_id: request_id.to_string(),
                signer_xrpl_address: local_signer.xrpl_address.clone(),
                der_signature: None,
                compressed_pubkey: None,
                error: Some(format!("enclave: {}", body.get("message").unwrap_or(&body))),
            };
        }

        let r_hex = body["signature"]["r"].as_str().unwrap_or("");
        let s_hex = body["signature"]["s"].as_str().unwrap_or("");
        let r_bytes = hex::decode(r_hex).unwrap_or_default();
        let s_bytes = hex::decode(s_hex).unwrap_or_default();
        let der = crate::xrpl_signer::der_encode_signature(&r_bytes, &s_bytes);

        SigningMessage::Response {
            request_id: request_id.to_string(),
            signer_xrpl_address: local_signer.xrpl_address.clone(),
            der_signature: Some(hex::encode_upper(&der)),
            compressed_pubkey: Some(local_signer.compressed_pubkey.to_uppercase()),
            error: None,
        }
    }

    /// Run the event loop. Call this in a tokio::spawn.
    pub async fn run(&mut self) {
        // Take channels out of self for use in select!
        let mut publish_rx = self.publish_rx.take();
        let mut election_rx = self.election_outbound_rx.take();
        let mut signing_rx = self.signing_request_rx.take();
        let mut path_a_delegation_rx = self.path_a_delegation_rx.take();
        let mut membership_epoch_rx = self.membership_epoch_rx.take();
        let mut mrenclave_governance_rx = self.mrenclave_governance_rx.take();
        let mut approved_signing_rx = self.approved_signing_rx.take();
        let mut spv_baseline_rx = self.spv_baseline_rx.take();
        let mut spv_baseline_apply_rx = self.spv_baseline_apply_rx.take();
        let mut unl_policy_rx = self.unl_policy_rx.take();
        let mut unl_status_rx = self.unl_status_rx.take();
        let mut membership_apply_rx = self.membership_apply_rx.take();
        let mut events_rx = self.events_publish_rx.take();
        let mut peer_quote_rx = self.peer_quote_publish_rx.take();
        let mut share_v2_rx = self.share_v2_publish_rx.take();
        let mut bootstrap_rx = self.bootstrap_publish_rx.take();
        let mut dkg_step_rx = self.dkg_step_publish_rx.take();
        let mut log_outbound_rx = self.log_outbound_rx.take();
        let mut head_report_done_rx = self.head_report_done_rx.take();
        let mut nack_done_rx = self.nack_done_rx.take();
        let mut xfer_done_rx = self.xfer_done_rx.take();

        let orders_topic_hash = self.orders_topic.hash();
        let election_topic_hash = self.election_topic.hash();
        let signing_topic_hash = self.signing_topic.hash();
        let events_topic_hash = self.events_topic.hash();
        let peer_quote_topic_hash = self.peer_quote_topic.hash();
        let share_v2_topic_hash = self.share_v2_topic.hash();
        let bootstrap_topic_hash = self.bootstrap_topic.hash();
        let dkg_step_topic_hash = self.dkg_step_topic.hash();
        let log_topic_hash = self.log_topic.hash();
        let log_cert_topic_hash = self.log_cert_topic.hash();

        let mut signing_cleanup = tokio::time::interval(Duration::from_secs(5));

        loop {
            tokio::select! {
                // Handle publish requests from sequencer
                Some(batch) = async {
                    match &mut publish_rx {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending::<Option<OrderBatch>>().await,
                    }
                } => {
                    match self.publish_batch(&batch) {
                        Ok(_) => info!(
                            seq = batch.seq_num,
                            orders = batch.orders.len(),
                            "published batch via gossipsub"
                        ),
                        Err(e) => warn!("gossipsub publish failed: {:#}", e),
                    }
                }

                // Handle election messages to publish
                Some(msg) = async {
                    match &mut election_rx {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending::<Option<ElectionMessage>>().await,
                    }
                } => {
                    if let Err(e) = self.publish_election(&msg) {
                        tracing::debug!("election publish: {:#}", e);
                    }
                }

                // Handle signing relay requests from withdrawal module
                Some(relay) = async {
                    match &mut signing_rx {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending::<Option<SigningRelay>>().await,
                    }
                } => {
                    // If the request is for our own local signer, handle locally
                    // (gossipsub doesn't deliver messages back to the sender)
                    if let Some(ref local) = self.local_signer {
                        if local.xrpl_address == relay.signer_xrpl_address {
                            info!(
                                req_id = %relay.request_id,
                                "signing locally (own address)"
                            );
                            let response = Self::handle_signing_request(
                                local,
                                self.escrow_xrpl_address.as_deref(),
                                &relay.request_id,
                                &relay.unsigned_tx,
                                &relay.signer_account_id_hex,
                                relay.quorum_bundle.as_deref(),
                                match (relay.withdrawal_user_id.as_deref(), relay.withdrawal_amount_fp8.as_deref()) {
                                    (Some(user_id), Some(amount_fp8)) => Some(WithdrawalClaim { user_id, amount_fp8, auth: relay.withdrawal_auth.as_ref() }),
                                    _ => None,
                                },
                            ).await;
                            let _ = relay.response_tx.send(response);
                            continue;
                        }
                    }

                    let msg = SigningMessage::Request {
                        request_id: relay.request_id.clone(),
                        requester_peer_id: self.peer_id.to_string(),
                        unsigned_tx: relay.unsigned_tx,
                        signer_account_id_hex: relay.signer_account_id_hex,
                        signer_xrpl_address: relay.signer_xrpl_address,
                        quorum_bundle: relay.quorum_bundle,
                        withdrawal_user_id: relay.withdrawal_user_id,
                        withdrawal_amount_fp8: relay.withdrawal_amount_fp8,
                        withdrawal_auth: relay.withdrawal_auth,
                    };
                    match self.publish_signing(&msg) {
                        Ok(_) => {
                            self.pending_signing.insert(relay.request_id, relay.response_tx);
                        }
                        Err(e) => {
                            warn!("signing publish failed: {:#}", e);
                            let _ = relay.response_tx.send(SigningMessage::Response {
                                request_id: "".into(),
                                signer_xrpl_address: "".into(),
                                der_signature: None,
                                compressed_pubkey: None,
                                error: Some(format!("P2P publish failed: {e}")),
                            });
                        }
                    }
                }

                // REQ-8 PRG-2 part 3/4: Path A delegation collection
                Some(relay) = async {
                    match &mut path_a_delegation_rx {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending::<Option<PathADelegationRelay>>().await,
                    }
                } => {
                    // If our local signer is one of the operators, sign locally too
                    // (gossipsub doesn't deliver to the publisher).
                    if let Some(ref local) = self.local_signer {
                        let local_response = Self::handle_path_a_delegation_request(
                            local,
                            &relay.request_id,
                            &relay.mrenclave_new,
                            &relay.ceremony_nonce,
                        ).await;
                        let _ = relay.responses_tx.send(local_response).await;
                    }

                    let msg = SigningMessage::PathADelegationRequest {
                        request_id: relay.request_id.clone(),
                        requester_peer_id: self.peer_id.to_string(),
                        mrenclave_new_hex: hex::encode(relay.mrenclave_new),
                        ceremony_nonce_hex: hex::encode(relay.ceremony_nonce),
                        // Empty signer fields broadcast to all peers; each
                        // peer's local signer is the addressee. The X-C1
                        // policy gate is in handle_path_a_delegation_request
                        // (re-derives hash locally; never trusts wire).
                        signer_account_id_hex: String::new(),
                        signer_xrpl_address: String::new(),
                    };
                    match self.publish_signing(&msg) {
                        Ok(_) => {
                            self.pending_path_a_delegation.insert(
                                relay.request_id, relay.responses_tx);
                        }
                        Err(e) => {
                            warn!("path-a delegation publish failed: {:#}", e);
                            let _ = relay.responses_tx.send(SigningMessage::Response {
                                request_id: relay.request_id,
                                signer_xrpl_address: String::new(),
                                der_signature: None,
                                compressed_pubkey: None,
                                error: Some(format!("P2P publish failed: {e}")),
                            }).await;
                        }
                    }
                }

                // β1: membership-epoch collection (mirrors delegation arm)
                Some(relay) = async {
                    match &mut membership_epoch_rx {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending::<Option<MembershipEpochRelay>>().await,
                    }
                } => {
                    // Local signer is also a co-signer; gossipsub doesn't
                    // deliver to the publisher, so sign locally too.
                    if let Some(ref local) = self.local_signer {
                        let local_response = Self::handle_membership_epoch_request(
                            local,
                            &relay.request_id,
                            &relay.escrow,
                            relay.proposed_epoch,
                            &relay.prev_epoch_hash,
                            &relay.new_signers,
                            relay.new_quorum,
                            relay.op,
                            &relay.new_member_mrenclave,
                            &relay.descriptor_sigs,
                        ).await;
                        let _ = relay.responses_tx.send(local_response).await;
                    }

                    let new_signers_wire: Vec<MembershipSignerWire> = relay
                        .new_signers
                        .iter()
                        .map(|s| MembershipSignerWire {
                            account_id_hex: hex::encode(s.account_id),
                            weight: s.weight,
                        })
                        .collect();
                    let msg = SigningMessage::MembershipEpochRequest {
                        request_id: relay.request_id.clone(),
                        requester_peer_id: self.peer_id.to_string(),
                        escrow_hex: hex::encode(relay.escrow),
                        proposed_epoch: relay.proposed_epoch,
                        prev_epoch_hash_hex: hex::encode(relay.prev_epoch_hash),
                        new_signers: new_signers_wire,
                        new_quorum: relay.new_quorum,
                        op: relay.op,
                        new_member_mrenclave_hex: hex::encode(relay.new_member_mrenclave),
                        descriptor_sigs_hex: hex::encode(&relay.descriptor_sigs),
                    };
                    match self.publish_signing(&msg) {
                        Ok(_) => {
                            self.pending_membership_epoch.insert(
                                relay.request_id, relay.responses_tx);
                        }
                        Err(e) => {
                            warn!("β1 membership-epoch publish failed: {:#}", e);
                            let _ = relay.responses_tx.send(SigningMessage::Response {
                                request_id: relay.request_id,
                                signer_xrpl_address: String::new(),
                                der_signature: None,
                                compressed_pubkey: None,
                                error: Some(format!("P2P publish failed: {e}")),
                            }).await;
                        }
                    }
                }

                // β4 Thread B: broadcast a governance/repro signing request to the
                // operator quorum; each signs on its OWN enclave typed route.
                Some(relay) = async {
                    match &mut mrenclave_governance_rx {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending::<Option<MrenclaveGovernanceRelay>>().await,
                    }
                } => {
                    // Local signer is a co-signer too; gossipsub doesn't deliver
                    // to the publisher, so sign locally as well.
                    if let Some(ref local) = self.local_signer {
                        let local_response = Self::handle_mrenclave_governance_request(
                            local,
                            &relay.request_id,
                            relay.kind,
                            &relay.mrenclave,
                            relay.op,
                            relay.proposed_epoch,
                            &relay.prev_allowlist_hash,
                        ).await;
                        let _ = relay.responses_tx.send(local_response).await;
                    }

                    let msg = SigningMessage::MrenclaveGovernanceRequest {
                        request_id: relay.request_id.clone(),
                        requester_peer_id: self.peer_id.to_string(),
                        kind: relay.kind,
                        mrenclave_hex: hex::encode(relay.mrenclave),
                        op: relay.op,
                        proposed_epoch: relay.proposed_epoch,
                        prev_allowlist_hash_hex: hex::encode(relay.prev_allowlist_hash),
                    };
                    match self.publish_signing(&msg) {
                        Ok(_) => {
                            self.pending_mrenclave_governance.insert(
                                relay.request_id, relay.responses_tx);
                        }
                        Err(e) => {
                            warn!("β4 mrenclave-governance publish failed: {:#}", e);
                            let _ = relay.responses_tx.send(SigningMessage::Response {
                                request_id: relay.request_id,
                                signer_xrpl_address: String::new(),
                                der_signature: None,
                                compressed_pubkey: None,
                                error: Some(format!("P2P publish failed: {e}")),
                            }).await;
                        }
                    }
                }

                // A peer's held delegation / governance / repro request the local operator approved.
                Some(req) = async {
                    match &mut approved_signing_rx {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending::<Option<crate::signing_approvals::ParkedRequest>>().await,
                    }
                } => {
                    let Some(local) = self.local_signer.clone() else {
                        warn!(req_id = %req.request_id, "approved signing request: no local signer — not signed");
                        continue;
                    };
                    info!(
                        req_id = %req.request_id,
                        kind = req.key.kind(),
                        from = %req.from_peer,
                        "held signing request approved by the local operator — signing locally"
                    );
                    let response = Self::sign_operator_request(&local, &req).await;
                    if let Err(e) = self.publish_signing(&response) {
                        error!("failed to publish an approved signing response: {:#}", e);
                    }
                }

                // #131 §6: broadcast a UNL POLICY proposal. Each receiver checks the anchor
                // against ITS OWN validated ledger before its enclave re-derives and signs.
                Some(relay) = async {
                    match &mut unl_policy_rx {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending::<Option<UnlPolicyRelay>>().await,
                    }
                } => {
                    if let (Some(cfg), Some(local)) =
                        (self.reserves_baseline_config.clone(), self.local_signer.clone())
                    {
                        if let Some(local_response) = Self::handle_unl_policy_request(
                            &cfg, &local, &relay.request_id, relay.log_domain, relay.proposed_epoch,
                            &relay.prev_unl_hash, relay.pinned_ledger_seq,
                            relay.quorum_num, relay.quorum_den,
                        ).await {
                            let _ = relay.responses_tx.send(local_response).await;
                        }
                    }
                    let msg = SigningMessage::UnlPolicyRequest {
                        request_id: relay.request_id.clone(),
                        requester_peer_id: self.peer_id.to_string(),
                        log_domain: relay.log_domain,
                        proposed_epoch: relay.proposed_epoch,
                        prev_unl_hash_hex: hex::encode(relay.prev_unl_hash),
                        pinned_ledger_seq: relay.pinned_ledger_seq,
                        quorum_num: relay.quorum_num,
                        quorum_den: relay.quorum_den,
                    };
                    match self.publish_signing(&msg) {
                        Ok(_) => { self.pending_unl_policy.insert(relay.request_id, relay.responses_tx); }
                        Err(e) => {
                            warn!("#131 §6 unl-policy publish failed: {:#}", e);
                            let _ = relay.responses_tx.send(SigningMessage::Response {
                                request_id: relay.request_id,
                                signer_xrpl_address: String::new(),
                                der_signature: None,
                                compressed_pubkey: None,
                                error: Some(format!("P2P publish failed: {e}")),
                            }).await;
                        }
                    }
                }
                Some(relay) = async {
                    match &mut unl_status_rx {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending::<Option<UnlStatusRelay>>().await,
                    }
                } => {
                    // Answer for ourselves first, so the operator sees this node even
                    // if every peer is unreachable.
                    if let Some(local) = self.local_signer.clone() {
                        let local_response =
                            Self::handle_unl_status_request(&local, &relay.request_id).await;
                        let _ = relay.responses_tx.send(local_response).await;
                    }
                    let msg = SigningMessage::UnlStatusRequest {
                        request_id: relay.request_id.clone(),
                        requester_peer_id: self.peer_id.to_string(),
                    };
                    match self.publish_signing(&msg) {
                        Ok(_) => { self.pending_unl_status.insert(relay.request_id, relay.responses_tx); }
                        Err(e) => {
                            warn!("#131 unl-status publish failed: {:#}", e);
                            let _ = relay.responses_tx.send(SigningMessage::UnlStatusResponse {
                                request_id: relay.request_id,
                                signer_xrpl_address: String::new(),
                                unl_epoch: 0,
                                digest_hex: String::new(),
                                pinned_ledger_seq: 0,
                                live_validators: 0,
                                error: Some(format!("P2P publish failed: {e}")),
                            }).await;
                        }
                    }
                }

                // #131 AC-BASE-2″ P2-c: broadcast ONE SPV proof to the operator quorum;
                // each receiver's enclave SPV-verifies it and cosigns the figure IT derives
                // (no re-query — the independence is the on-chain validator quorum in the
                // blob). The initiator cosigns locally too (gossipsub doesn't self-deliver).
                Some(relay) = async {
                    match &mut spv_baseline_rx {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending::<Option<SpvBaselineRelay>>().await,
                    }
                } => {
                    if let Some(local) = self.local_signer.clone() {
                        if let Some(local_response) = Self::handle_spv_baseline_request(
                            &local, &relay.request_id, &relay.proof_blob_hex, &relay.excluded_hex,
                        ).await {
                            let _ = relay.responses_tx.send(local_response).await;
                        }
                    }

                    let msg = SigningMessage::SpvBaselineRequest {
                        request_id: relay.request_id.clone(),
                        requester_peer_id: self.peer_id.to_string(),
                        proof_blob_hex: relay.proof_blob_hex.clone(),
                        excluded_hex: relay.excluded_hex.clone(),
                    };
                    match self.publish_signing(&msg) {
                        Ok(_) => {
                            self.pending_spv_baseline.insert(relay.request_id, relay.responses_tx);
                        }
                        Err(e) => {
                            warn!("#131 reserves-spv publish failed: {:#}", e);
                            let _ = relay.responses_tx.send(SigningMessage::Response {
                                request_id: relay.request_id,
                                signer_xrpl_address: String::new(),
                                der_signature: None,
                                compressed_pubkey: None,
                                error: Some(format!("P2P publish failed: {e}")),
                            }).await;
                        }
                    }
                }

                // β3.2b: membership-apply broadcast (seal / confirm). One node
                // collects/assembles, then broadcasts the SAME apply to all so
                // every node applies it to its OWN loopback enclave + acks.
                Some(relay) = async {
                    match &mut membership_apply_rx {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending::<Option<MembershipApplyRelay>>().await,
                    }
                } => {
                    // The local node is also a member: gossipsub doesn't deliver
                    // to the publisher, so apply locally too.
                    if let Some(ref local) = self.local_signer {
                        let local_ack = Self::handle_membership_apply(
                            local, &relay.request_id, &relay.payload).await;
                        // REQ-β3.2c-impl (D-1): retain the current membership tuple
                        // ONLY after this node's own enclave accepted the apply, so
                        // it can later serve a joining newcomer. The driving node
                        // retains here (gossipsub does not deliver to the publisher,
                        // so it won't also hit the inbound site below).
                        if matches!(&local_ack, SigningMessage::Response { error: None, .. }) {
                            if let Some(db) = self.db.as_ref() {
                                Self::persist_retention(db, &relay.payload).await;
                            }
                        }
                        let _ = relay.responses_tx.send(local_ack).await;
                    }

                    let msg = SigningMessage::MembershipApply {
                        request_id: relay.request_id.clone(),
                        requester_peer_id: self.peer_id.to_string(),
                        payload: relay.payload.clone(),
                    };
                    match self.publish_signing(&msg) {
                        Ok(_) => {
                            self.pending_membership_apply.insert(
                                relay.request_id, relay.responses_tx);
                        }
                        Err(e) => {
                            warn!("β3.2b membership-apply publish failed: {:#}", e);
                            let _ = relay.responses_tx.send(SigningMessage::Response {
                                request_id: relay.request_id,
                                signer_xrpl_address: String::new(),
                                der_signature: None,
                                compressed_pubkey: None,
                                error: Some(format!("P2P publish failed: {e}")),
                            }).await;
                        }
                    }
                }

                // #131 AC-BASE-2″ P2-c: SPV-baseline apply-broadcast. After the driver
                // assembles ONE 2-of-N bundle, it broadcasts the SAME untrusted proof +
                // bundle to all so every node re-verifies in-enclave and seals its OWN
                // custody floor + acks (not just the leader). Mirrors membership-apply.
                Some(relay) = async {
                    match &mut spv_baseline_apply_rx {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending::<Option<SpvBaselineApplyRelay>>().await,
                    }
                } => {
                    // The local node is also a member: gossipsub doesn't deliver to the
                    // publisher, so apply locally too (the leader seals via THIS path).
                    if let Some(ref local) = self.local_signer {
                        let local_ack = Self::handle_spv_baseline_apply(
                            local,
                            &relay.request_id,
                            &relay.proof_blob_hex,
                            &relay.bundle_hex,
                            &relay.fingerprints,
                            &relay.excluded_hex,
                        ).await;
                        let _ = relay.responses_tx.send(local_ack).await;
                    }

                    let msg = SigningMessage::SpvBaselineApply {
                        request_id: relay.request_id.clone(),
                        requester_peer_id: self.peer_id.to_string(),
                        proof_blob_hex: relay.proof_blob_hex.clone(),
                        bundle_hex: relay.bundle_hex.clone(),
                        fingerprints: relay.fingerprints.clone(),
                        excluded_hex: relay.excluded_hex.clone(),
                    };
                    match self.publish_signing(&msg) {
                        Ok(_) => {
                            self.pending_spv_baseline_apply.insert(
                                relay.request_id, relay.responses_tx);
                        }
                        Err(e) => {
                            warn!("#131 spv-baseline-apply publish failed: {:#}", e);
                            let _ = relay.responses_tx.send(SigningMessage::Response {
                                request_id: relay.request_id,
                                signer_xrpl_address: String::new(),
                                der_signature: None,
                                compressed_pubkey: None,
                                error: Some(format!("P2P publish failed: {e}")),
                            }).await;
                        }
                    }
                }

                // Publish state events (sequencer → validators)
                Some(event) = async {
                    match &mut events_rx {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending::<Option<StateEvent>>().await,
                    }
                } => {
                    if let Ok(data) = serde_json::to_vec(&event) {
                        if let Err(e) = self.swarm.behaviour_mut().gossipsub
                            .publish(self.events_topic.clone(), data) {
                            warn!("events publish failed: {:#}", e);
                        }
                    }
                }

                // β3.2c: publish own bootstrap Request/Deliver
                Some(msg) = async {
                    match &mut bootstrap_rx {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending::<Option<BootstrapMessage>>().await,
                    }
                } => {
                    if let Ok(data) = serde_json::to_vec(&msg) {
                        if let Err(e) = self.swarm.behaviour_mut().gossipsub
                            .publish(self.bootstrap_topic.clone(), data) {
                            warn!("bootstrap publish failed: {:#}", e);
                        }
                    }
                }

                // Path A: publish own peer-quote announcement
                Some(msg) = async {
                    match &mut peer_quote_rx {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending::<Option<PeerQuoteMessage>>().await,
                    }
                } => {
                    if let Ok(data) = serde_json::to_vec(&msg) {
                        match self.swarm.behaviour_mut().gossipsub
                            .publish(self.peer_quote_topic.clone(), data) {
                            Ok(_) => {
                                debug!(kind = msg.kind(), "published peer-quote message");
                            }
                            Err(e) => warn!("peer-quote publish failed: {:#}", e),
                        }
                    }
                }

                // Path A: publish v2 share envelope to targeted recipient
                Some(msg) = async {
                    match &mut share_v2_rx {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending::<Option<ShareEnvelopeV2Message>>().await,
                    }
                } => {
                    if let Ok(data) = serde_json::to_vec(&msg) {
                        match self.swarm.behaviour_mut().gossipsub
                            .publish(self.share_v2_topic.clone(), data) {
                            Ok(_) => {
                                let ShareEnvelopeV2Message::Deliver {
                                    ref recipient_pubkey, shard_id, signer_id, ..
                                } = msg;
                                info!(
                                    recipient_pubkey = %recipient_pubkey,
                                    shard_id = shard_id,
                                    signer_id = signer_id,
                                    "published v2 share envelope"
                                );
                            }
                            Err(e) => warn!("share-v2 publish failed: {:#}", e),
                        }
                    }
                }

                // Phase 2.1c-D: publish DKG ceremony coordination messages
                Some(msg) = async {
                    match &mut dkg_step_rx {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending::<Option<DkgStepMessage>>().await,
                    }
                } => {
                    if let Ok(data) = serde_json::to_vec(&msg) {
                        match self.swarm.behaviour_mut().gossipsub
                            .publish(self.dkg_step_topic.clone(), data) {
                            Ok(_) => info!(?msg, "published dkg-step message"),
                            Err(e) => warn!("dkg-step publish failed: {:#}", e),
                        }
                    }
                }

                // Cleanup timed-out signing requests
                _ = signing_cleanup.tick() => {
                    // oneshot senders that are closed (receiver dropped) get cleaned up
                    self.pending_signing.retain(|_, tx| !tx.is_closed());
                    // mpsc senders for path-a delegation: same closed-receiver
                    // detection. Collector drops the receive end on timeout
                    // or quorum-met; we GC entries here to bound memory.
                    self.pending_path_a_delegation.retain(|_, tx| !tx.is_closed());
                    // β1 membership-epoch collectors: same GC.
                    self.pending_membership_epoch.retain(|_, tx| !tx.is_closed());
                    self.pending_mrenclave_governance.retain(|_, tx| !tx.is_closed());
                    // β3.2b membership-apply collectors: same GC.
                    self.pending_membership_apply.retain(|_, tx| !tx.is_closed());
                    // #131 AC-BASE-2″ P2-c SPV-baseline-apply collectors: same GC.
                    self.pending_spv_baseline_apply.retain(|_, tx| !tx.is_closed());
                    self.redial_disconnected();
                }

                // Replicated log: publish a header/share, or start a bounded fetch from a member.
                Some(out) = async {
                    match &mut log_outbound_rx {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending::<Option<crate::log_transport::LogOutbound>>().await,
                    }
                } => {
                    self.on_log_outbound(out);
                }

                // D11.3: this node's enclave answered a member's head-report request.
                Some((id, report)) = async {
                    match &mut head_report_done_rx {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending::<Option<(u64, crate::log_transport::HeadReportResponse)>>().await,
                    }
                } => {
                    if let Some(ch) = self.head_report_pending.remove(&id) {
                        let _ = self.swarm.behaviour_mut().log_head_report.send_response(ch, report);
                    }
                }

                // This node's enclave answered a member's NACK request.
                Some((id, nack)) = async {
                    match &mut nack_done_rx {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending::<Option<(u64, crate::log_transport::NackResponse)>>().await,
                    }
                } => {
                    if let Some(ch) = self.nack_pending.remove(&id) {
                        let _ = self.swarm.behaviour_mut().log_nack.send_response(ch, nack);
                    }
                }

                // O-c: this node's enclave answered a member's state-transfer request.
                Some((id, resp)) = async {
                    match &mut xfer_done_rx {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending::<Option<(u64, crate::log_xfer::XferResponse)>>().await,
                    }
                } => {
                    if let Some(ch) = self.xfer_pending.remove(&id) {
                        let _ = self.swarm.behaviour_mut().log_xfer.send_response(ch, resp);
                    }
                }

                // Handle swarm events
                event = self.swarm.select_next_some() => {
            match event {
                SwarmEvent::Behaviour(PerpBehaviourEvent::Gossipsub(
                    gossipsub::Event::Message {
                        propagation_source,
                        message,
                        ..
                    },
                )) => {
                    if message.topic == log_topic_hash || message.topic == log_cert_topic_hash {
                        self.on_log_gossip(&propagation_source, &message).await;
                        continue;
                    }
                    if message.topic == orders_topic_hash {
                        match serde_json::from_slice::<OrderBatch>(&message.data) {
                            Ok(batch) => {
                                // O-H3: carry the AUTHENTICATED publisher identity. gossipsub
                                // Signed + ValidationMode::Strict set+verify message.source to the
                                // signing key's PeerId, so this is the origin a meshed peer cannot
                                // forge. propagation_source is only the relay hop. The validator
                                // binds authed_source to the elected leader at the leader-gate.
                                let authed_source = message.source.map(|p| p.to_string());
                                info!(
                                    seq = batch.seq_num,
                                    orders = batch.orders.len(),
                                    relay = %propagation_source,
                                    source = authed_source.as_deref().unwrap_or("<unsigned>"),
                                    "received order batch"
                                );
                                if let Err(e) = self.batch_tx.send((batch, authed_source)).await {
                                    error!("failed to forward batch: {:#}", e);
                                }
                            }
                            Err(e) => {
                                warn!("invalid batch from {}: {:#}", propagation_source, e);
                            }
                        }
                    } else if message.topic == election_topic_hash {
                        match serde_json::from_slice::<ElectionMessage>(&message.data) {
                            Ok(msg) => {
                                let author = message.source.map(|p| p.to_string());
                                if let Some(ref members) = self.member_peers {
                                    if !member_allowed(members, &propagation_source, message.source.as_ref()) {
                                        warn!(
                                            relay = %propagation_source,
                                            author = author.as_deref().unwrap_or("<unsigned>"),
                                            "dropping election message from outside the member peers"
                                        );
                                        continue;
                                    }
                                }
                                if !crate::election::origin_bound(&msg, author.as_deref()) {
                                    warn!(
                                        relay = %propagation_source,
                                        author = author.as_deref().unwrap_or("<unsigned>"),
                                        declared = msg.declared_peer_id(),
                                        "dropping election message not sent by the peer it names"
                                    );
                                    continue;
                                }
                                if let Err(e) = self.election_inbound_tx.send(msg).await {
                                    error!("failed to forward election msg: {:#}", e);
                                }
                            }
                            Err(e) => {
                                warn!("invalid election msg from {}: {:#}", propagation_source, e);
                            }
                        }
                    } else if message.topic == signing_topic_hash {
                        match serde_json::from_slice::<SigningMessage>(&message.data) {
                            Ok(SigningMessage::Request {
                                request_id,
                                requester_peer_id,
                                unsigned_tx,
                                signer_account_id_hex,
                                signer_xrpl_address,
                                quorum_bundle,
                                withdrawal_user_id,
                                withdrawal_amount_fp8,
                                withdrawal_auth,
                            }) => {
                                // Is this request addressed to our local signer?
                                // Clone up-front so subsequent borrows can mutate
                                // self for rate/replay bookkeeping.
                                let local_opt = self
                                    .local_signer
                                    .as_ref()
                                    .filter(|l| l.xrpl_address == signer_xrpl_address)
                                    .cloned();
                                let Some(local) = local_opt else {
                                    // Not for us — gossipsub delivered it anyway.
                                    continue;
                                };

                                // X-C1: peer allowlist. `propagation_source`
                                // is the authenticated libp2p peer_id of the
                                // node that forwarded this to us, not the
                                // self-reported `requester_peer_id` field.
                                if let Some(ref allow) = self.member_peers {
                                    if !member_allowed(allow, &propagation_source, message.source.as_ref()) {
                                        warn!(
                                            req_id = %request_id,
                                            from = %propagation_source,
                                            "X-C1: signing request from peer outside allowlist — dropped"
                                        );
                                        continue;
                                    }
                                }
                                // X-C1: per-peer rate limit.
                                if !self.check_signing_rate(&propagation_source) {
                                    warn!(
                                        req_id = %request_id,
                                        from = %propagation_source,
                                        "X-C1: signing request rate-limited"
                                    );
                                    continue;
                                }
                                // X-C1: replay guard.
                                if !self.mark_signing_request_fresh(&request_id) {
                                    warn!(
                                        req_id = %request_id,
                                        from = %propagation_source,
                                        "X-C1: duplicate request_id — dropped"
                                    );
                                    continue;
                                }
                                info!(
                                    req_id = %request_id,
                                    from = %requester_peer_id,
                                    propagation = %propagation_source,
                                    "signing request received — signing locally"
                                );
                                let escrow = self.escrow_xrpl_address.clone();
                                let response = Self::handle_signing_request(
                                    &local,
                                    escrow.as_deref(),
                                    &request_id,
                                    &unsigned_tx,
                                    &signer_account_id_hex,
                                    quorum_bundle.as_deref(),
                                    match (withdrawal_user_id.as_deref(), withdrawal_amount_fp8.as_deref()) {
                                        (Some(user_id), Some(amount_fp8)) => Some(WithdrawalClaim { user_id, amount_fp8, auth: withdrawal_auth.as_ref() }),
                                        _ => None,
                                    },
                                ).await;
                                if let Err(e) = self.publish_signing(&response) {
                                    error!("failed to publish signing response: {:#}", e);
                                }
                            }
                            Ok(SigningMessage::Response {
                                request_id,
                                ..
                            }) => {
                                // REQ-8 PRG-2 part 3/4: route by request_id
                                // prefix. Path A delegation responses go to
                                // mpsc (multi-receiver); XRPL multisig
                                // responses go to oneshot.
                                if request_id.starts_with("pa-delegation-") {
                                    if let Some(tx) =
                                        self.pending_path_a_delegation.get(&request_id) {
                                        if let Ok(msg) = serde_json::from_slice::<SigningMessage>(&message.data) {
                                            let _ = tx.send(msg).await;
                                        }
                                    }
                                } else if request_id.starts_with("beta1-membership-") {
                                    if let Some(tx) =
                                        self.pending_membership_epoch.get(&request_id) {
                                        if let Ok(msg) = serde_json::from_slice::<SigningMessage>(&message.data) {
                                            let _ = tx.send(msg).await;
                                        }
                                    }
                                } else if request_id.starts_with("mrenclave-gov-") {
                                    if let Some(tx) =
                                        self.pending_mrenclave_governance.get(&request_id) {
                                        if let Ok(msg) = serde_json::from_slice::<SigningMessage>(&message.data) {
                                            let _ = tx.send(msg).await;
                                        }
                                    }
                                } else if request_id.starts_with("beta-apply-") {
                                    // Both the membership-apply and the #131 SPV-baseline-apply
                                    // broadcasts use the "beta-apply-" prefix; each request_id
                                    // (a fresh UUID) lives in exactly one of the two pending
                                    // maps, so try membership first and fall back to the SPV
                                    // baseline apply collector.
                                    if let Some(tx) =
                                        self.pending_membership_apply.get(&request_id) {
                                        if let Ok(msg) = serde_json::from_slice::<SigningMessage>(&message.data) {
                                            let _ = tx.send(msg).await;
                                        }
                                    } else if let Some(tx) =
                                        self.pending_spv_baseline_apply.get(&request_id) {
                                        if let Ok(msg) = serde_json::from_slice::<SigningMessage>(&message.data) {
                                            let _ = tx.send(msg).await;
                                        }
                                    }
                                } else if request_id.starts_with("unl-policy-") {
                                    if let Some(tx) = self.pending_unl_policy.get(&request_id) {
                                        if let Ok(msg) = serde_json::from_slice::<SigningMessage>(&message.data) {
                                            let _ = tx.send(msg).await;
                                        }
                                    }
                                } else if request_id.starts_with("reserves-spv-") {
                                    if let Some(tx) =
                                        self.pending_spv_baseline.get(&request_id) {
                                        if let Ok(msg) = serde_json::from_slice::<SigningMessage>(&message.data) {
                                            let _ = tx.send(msg).await;
                                        }
                                    }
                                } else if let Some(tx) = self.pending_signing.remove(&request_id) {
                                    if let Ok(msg) = serde_json::from_slice::<SigningMessage>(&message.data) {
                                        let _ = tx.send(msg);
                                    }
                                }
                            }
                            Ok(SigningMessage::PathADelegationRequest {
                                request_id,
                                requester_peer_id,
                                mrenclave_new_hex,
                                ceremony_nonce_hex,
                                signer_account_id_hex: _,
                                signer_xrpl_address: _,
                            }) => {
                                // REQ-8 PRG-2 part 3/4: Path A delegation
                                // signing request from a peer's ceremony
                                // driver. We sign IF we have a local signer
                                // (every operator is a co-signer in the
                                // M-of-N quorum); the X-C1 policy gate is
                                // in handle_path_a_delegation_request which
                                // re-derives the message hash locally from
                                // the bytes carried here.
                                let local_opt = self.local_signer.clone();
                                let Some(local) = local_opt else {
                                    continue;
                                };

                                // X-C1: peer allowlist + per-peer rate
                                // limit + replay guard, mirroring the
                                // existing XRPL signing path. Unlike that
                                // path, no member list means no peer is
                                // accepted.
                                if !self.operator_signing_peer_allowed(&propagation_source, message.source.as_ref()) {
                                    warn!(
                                        req_id = %request_id,
                                        from = %propagation_source,
                                        members_configured = self.member_peers.is_some(),
                                        "path-a delegation request not from a member peer (--member-peers) — dropped"
                                    );
                                    continue;
                                }
                                if !self.check_signing_rate(&propagation_source) {
                                    warn!(req_id = %request_id, "X-C1: path-a delegation rate-limited");
                                    continue;
                                }
                                if !self.mark_signing_request_fresh(&request_id) {
                                    warn!(req_id = %request_id, "X-C1: duplicate path-a delegation request_id — dropped");
                                    continue;
                                }

                                let mre_bytes = match hex::decode(&mrenclave_new_hex) {
                                    Ok(b) if b.len() == 32 => {
                                        let mut a = [0u8; 32];
                                        a.copy_from_slice(&b);
                                        a
                                    }
                                    _ => {
                                        warn!(req_id = %request_id, "path-a delegation: bad mrenclave_new_hex");
                                        continue;
                                    }
                                };
                                let nonce_bytes = match hex::decode(&ceremony_nonce_hex) {
                                    Ok(b) if b.len() == 32 => {
                                        let mut a = [0u8; 32];
                                        a.copy_from_slice(&b);
                                        a
                                    }
                                    _ => {
                                        warn!(req_id = %request_id, "path-a delegation: bad ceremony_nonce_hex");
                                        continue;
                                    }
                                };

                                info!(
                                    req_id = %request_id,
                                    from = %requester_peer_id,
                                    propagation = %propagation_source,
                                    "path-a delegation request received"
                                );
                                let Some(req) = self.operator_approval(crate::signing_approvals::ParkedRequest {
                                    request_id: request_id.clone(),
                                    key: crate::signing_approvals::ApprovalKey::Delegation {
                                        mrenclave_new: mre_bytes,
                                        ceremony_nonce: nonce_bytes,
                                    },
                                    from_peer: propagation_source.to_string(),
                                    received: Instant::now(),
                                }) else {
                                    continue;
                                };
                                info!(req_id = %request_id, "path-a delegation approved by the local operator — signing locally");
                                let response = Self::sign_operator_request(&local, &req).await;
                                if let Err(e) = self.publish_signing(&response) {
                                    error!("failed to publish path-a delegation response: {:#}", e);
                                }
                            }
                            Ok(SigningMessage::MembershipEpochRequest {
                                request_id,
                                requester_peer_id,
                                escrow_hex,
                                proposed_epoch,
                                prev_epoch_hash_hex,
                                new_signers,
                                new_quorum,
                                op,
                                new_member_mrenclave_hex,
                                descriptor_sigs_hex,
                            }) => {
                                // β1: off-chain membership-epoch authorisation
                                // from a peer's ceremony driver. Sign IF we
                                // have a local signer (every operator is a
                                // co-signer); the X-C1 gate is in
                                // handle_membership_epoch_request, which
                                // re-derives the message hash locally from the
                                // full proposed set carried here.
                                let local_opt = self.local_signer.clone();
                                let Some(local) = local_opt else {
                                    continue;
                                };

                                // X-C1: peer allowlist + rate limit + replay
                                // guard, mirroring the existing signing paths.
                                if let Some(ref allow) = self.member_peers {
                                    if !member_allowed(allow, &propagation_source, message.source.as_ref()) {
                                        warn!(
                                            req_id = %request_id,
                                            from = %propagation_source,
                                            "X-C1: β1 membership request from peer outside allowlist — dropped"
                                        );
                                        continue;
                                    }
                                }
                                if !self.check_signing_rate(&propagation_source) {
                                    warn!(req_id = %request_id, "X-C1: β1 membership request rate-limited");
                                    continue;
                                }
                                if !self.mark_signing_request_fresh(&request_id) {
                                    warn!(req_id = %request_id, "X-C1: duplicate β1 membership request_id — dropped");
                                    continue;
                                }

                                let escrow = match decode_20(&escrow_hex) {
                                    Some(a) => a,
                                    None => {
                                        warn!(req_id = %request_id, "β1 membership: bad escrow_hex");
                                        continue;
                                    }
                                };
                                let prev_epoch_hash = match decode_32(&prev_epoch_hash_hex) {
                                    Some(a) => a,
                                    None => {
                                        warn!(req_id = %request_id, "β1 membership: bad prev_epoch_hash_hex");
                                        continue;
                                    }
                                };
                                let mut signers =
                                    Vec::with_capacity(new_signers.len());
                                let mut bad = false;
                                for s in &new_signers {
                                    match decode_20(&s.account_id_hex) {
                                        Some(account_id) => signers.push(
                                            crate::membership_canonical::SignerEntry {
                                                account_id,
                                                weight: s.weight,
                                            },
                                        ),
                                        None => {
                                            bad = true;
                                            break;
                                        }
                                    }
                                }
                                if bad {
                                    warn!(req_id = %request_id, "β1 membership: bad signer account_id_hex");
                                    continue;
                                }

                                info!(
                                    req_id = %request_id,
                                    from = %requester_peer_id,
                                    propagation = %propagation_source,
                                    epoch = proposed_epoch,
                                    signers = signers.len(),
                                    "β1 membership-epoch request received — signing locally"
                                );
                                // decision (b): decode the carried descriptor. A bad member hash
                                // or odd-length sigs is not trusted — the enclave would refuse
                                // anyway — so decode leniently (zero member / empty sigs) and let
                                // the in-enclave validation be the gate.
                                let new_member_mrenclave =
                                    decode_32(&new_member_mrenclave_hex).unwrap_or([0u8; 32]);
                                let descriptor_sigs =
                                    hex::decode(&descriptor_sigs_hex).unwrap_or_default();
                                let response = Self::handle_membership_epoch_request(
                                    &local,
                                    &request_id,
                                    &escrow,
                                    proposed_epoch,
                                    &prev_epoch_hash,
                                    &signers,
                                    new_quorum,
                                    op,
                                    &new_member_mrenclave,
                                    &descriptor_sigs,
                                ).await;
                                if let Err(e) = self.publish_signing(&response) {
                                    error!("failed to publish β1 membership response: {:#}", e);
                                }
                            }
                            Ok(SigningMessage::MrenclaveGovernanceRequest {
                                request_id,
                                requester_peer_id,
                                kind,
                                mrenclave_hex,
                                op,
                                proposed_epoch,
                                prev_allowlist_hash_hex,
                            }) => {
                                // β4 Thread B: a governance/repro signing request
                                // from a peer's governance driver. Sign IF we have
                                // a local signer; the enclave re-derives the
                                // domain-separated message from the structured
                                // fields, so nothing is trusted from the wire.
                                let local_opt = self.local_signer.clone();
                                let Some(local) = local_opt else {
                                    continue;
                                };
                                // No member list means no peer is accepted.
                                if !self.operator_signing_peer_allowed(&propagation_source, message.source.as_ref()) {
                                    warn!(
                                        req_id = %request_id,
                                        from = %propagation_source,
                                        members_configured = self.member_peers.is_some(),
                                        "β4 mrenclave-gov request not from a member peer (--member-peers) — dropped"
                                    );
                                    continue;
                                }
                                if !self.check_signing_rate(&propagation_source) {
                                    warn!(req_id = %request_id, "X-C1: β4 mrenclave-gov request rate-limited");
                                    continue;
                                }
                                if !self.mark_signing_request_fresh(&request_id) {
                                    warn!(req_id = %request_id, "X-C1: duplicate β4 mrenclave-gov request_id — dropped");
                                    continue;
                                }
                                let mrenclave = match decode_32(&mrenclave_hex) {
                                    Some(a) => a,
                                    None => {
                                        warn!(req_id = %request_id, "β4 mrenclave-gov: bad mrenclave_hex");
                                        continue;
                                    }
                                };
                                let prev_allowlist_hash = match decode_32(&prev_allowlist_hash_hex) {
                                    Some(a) => a,
                                    None => {
                                        warn!(req_id = %request_id, "β4 mrenclave-gov: bad prev_allowlist_hash_hex");
                                        continue;
                                    }
                                };
                                info!(
                                    req_id = %request_id,
                                    from = %requester_peer_id,
                                    propagation = %propagation_source,
                                    ?kind,
                                    "β4 mrenclave-governance request received"
                                );
                                let key = match kind {
                                    MrenclaveSignKind::Governance => crate::signing_approvals::ApprovalKey::Governance {
                                        op,
                                        mrenclave,
                                        proposed_epoch,
                                        prev_allowlist_hash,
                                    },
                                    MrenclaveSignKind::Repro => crate::signing_approvals::ApprovalKey::Repro { mrenclave },
                                };
                                let Some(req) = self.operator_approval(crate::signing_approvals::ParkedRequest {
                                    request_id: request_id.clone(),
                                    key,
                                    from_peer: propagation_source.to_string(),
                                    received: Instant::now(),
                                }) else {
                                    continue;
                                };
                                info!(req_id = %request_id, ?kind, "β4 mrenclave-governance request approved by the local operator — signing locally");
                                let response = Self::sign_operator_request(&local, &req).await;
                                if let Err(e) = self.publish_signing(&response) {
                                    error!("failed to publish β4 mrenclave-gov response: {:#}", e);
                                }
                            }
                            Ok(SigningMessage::UnlPolicyRequest {
                                request_id,
                                requester_peer_id,
                                log_domain,
                                proposed_epoch,
                                prev_unl_hash_hex,
                                pinned_ledger_seq,
                                quorum_num,
                                quorum_den,
                            }) => {
                                let cfg_opt = self.reserves_baseline_config.clone();
                                let local_opt = self.local_signer.clone();
                                let (Some(cfg), Some(local)) = (cfg_opt, local_opt) else { continue; };
                                if let Some(ref allow) = self.member_peers {
                                    if !member_allowed(allow, &propagation_source, message.source.as_ref()) {
                                        warn!(req_id = %request_id, from = %propagation_source,
                                              "X-C1: #131 unl-policy request from peer outside allowlist — dropped");
                                        continue;
                                    }
                                }
                                if !self.check_signing_rate(&propagation_source) {
                                    warn!(req_id = %request_id, "X-C1: #131 unl-policy request rate-limited");
                                    continue;
                                }
                                if !self.mark_signing_request_fresh(&request_id) {
                                    warn!(req_id = %request_id, "X-C1: duplicate #131 unl-policy request_id — dropped");
                                    continue;
                                }
                                let prev = match decode_32(&prev_unl_hash_hex) {
                                    Some(h) => h,
                                    None => { warn!(req_id = %request_id, "#131 unl-policy: bad prev_unl_hash_hex"); continue; }
                                };
                                info!(req_id = %request_id, from = %requester_peer_id,
                                      pinned = pinned_ledger_seq,
                                      "#131 §6 unl-policy request — checking the anchor against OUR OWN validated ledger");
                                if let Some(response) = Self::handle_unl_policy_request(
                                    &cfg, &local, &request_id, log_domain, proposed_epoch, &prev,
                                    pinned_ledger_seq, quorum_num, quorum_den,
                                ).await {
                                    if let Err(e) = self.publish_signing(&response) {
                                        error!("failed to publish #131 unl-policy response: {:#}", e);
                                    }
                                }
                            }
                            Ok(SigningMessage::UnlStatusRequest {
                                request_id,
                                requester_peer_id,
                            }) => {
                                let Some(local) = self.local_signer.clone() else { continue; };
                                // Read-only, but still an inbound message that makes this
                                // node do work, so it carries the same X-C1 guards as its
                                // signing siblings rather than a weaker set.
                                if let Some(ref allow) = self.member_peers {
                                    if !member_allowed(allow, &propagation_source, message.source.as_ref()) {
                                        warn!(req_id = %request_id, from = %propagation_source,
                                              "X-C1: unl-status request from peer outside allowlist — dropped");
                                        continue;
                                    }
                                }
                                if !self.check_signing_rate(&propagation_source) {
                                    warn!(req_id = %request_id, "X-C1: unl-status request rate-limited");
                                    continue;
                                }
                                if !self.mark_signing_request_fresh(&request_id) {
                                    warn!(req_id = %request_id, "X-C1: duplicate unl-status request_id — dropped");
                                    continue;
                                }
                                info!(req_id = %request_id, from = %requester_peer_id,
                                      "#131 unl-status request — reporting the §6 record THIS node holds");
                                let response =
                                    Self::handle_unl_status_request(&local, &request_id).await;
                                if let Err(e) = self.publish_signing(&response) {
                                    error!("failed to publish unl-status response: {:#}", e);
                                }
                            }
                            // Routed HERE, not by the generic prefix chain: that chain
                            // lives inside the `SigningMessage::Response` arm and only
                            // ever sees that variant, so a distinct response type must
                            // carry its own routing or it is silently dropped. It WAS
                            // dropped — the collector's unit test injects responses
                            // straight into the channel and so never crossed this line.
                            Ok(SigningMessage::UnlStatusResponse { request_id, .. }) => {
                                if let Some(tx) = self.pending_unl_status.get(&request_id) {
                                    if let Ok(msg) =
                                        serde_json::from_slice::<SigningMessage>(&message.data)
                                    {
                                        let _ = tx.send(msg).await;
                                    }
                                }
                            }
                            Ok(SigningMessage::SpvBaselineRequest {
                                request_id,
                                requester_peer_id,
                                proof_blob_hex,
                                excluded_hex,
                            }) => {
                                // #131 AC-BASE-2″ P2-c: an SPV baseline co-sign request. OUR
                                // enclave independently SPV-verifies the proof and cosigns the
                                // figure IT derives (escrow/issuer pinned in-enclave; nothing
                                // trusted from the wire but the proof bytes, which are verified).
                                let local_opt = self.local_signer.clone();
                                let Some(local) = local_opt else {
                                    continue;
                                };
                                if let Some(ref allow) = self.member_peers {
                                    if !member_allowed(allow, &propagation_source, message.source.as_ref()) {
                                        warn!(
                                            req_id = %request_id,
                                            from = %propagation_source,
                                            "X-C1: #131 reserves-spv request from peer outside allowlist — dropped"
                                        );
                                        continue;
                                    }
                                }
                                if !self.check_signing_rate(&propagation_source) {
                                    warn!(req_id = %request_id, "X-C1: #131 reserves-spv request rate-limited");
                                    continue;
                                }
                                if !self.mark_signing_request_fresh(&request_id) {
                                    warn!(req_id = %request_id, "X-C1: duplicate #131 reserves-spv request_id — dropped");
                                    continue;
                                }
                                info!(
                                    req_id = %request_id,
                                    from = %requester_peer_id,
                                    propagation = %propagation_source,
                                    "#131 reserves-spv request received — SPV-verifying + cosigning locally"
                                );
                                if let Some(response) = Self::handle_spv_baseline_request(
                                    &local, &request_id, &proof_blob_hex, &excluded_hex,
                                ).await {
                                    if let Err(e) = self.publish_signing(&response) {
                                        error!("failed to publish #131 reserves-spv response: {:#}", e);
                                    }
                                }
                            }
                            Ok(SigningMessage::MembershipApply {
                                request_id,
                                requester_peer_id,
                                payload,
                            }) => {
                                // β3.2b: a membership-apply broadcast from the
                                // driving node. Apply to THIS node's loopback
                                // enclave (seal or confirm) and publish an ack.
                                // handle_membership_apply re-derives every value
                                // from the carried payload and targets localhost
                                // only (X-C1 loopback guard inside).
                                let local_opt = self.local_signer.clone();
                                let Some(local) = local_opt else {
                                    continue;
                                };

                                // X-C1: peer allowlist + rate limit + replay
                                // guard, mirroring the signing paths.
                                if let Some(ref allow) = self.member_peers {
                                    if !member_allowed(allow, &propagation_source, message.source.as_ref()) {
                                        warn!(
                                            req_id = %request_id,
                                            from = %propagation_source,
                                            "X-C1: β membership-apply from peer outside allowlist — dropped"
                                        );
                                        continue;
                                    }
                                }
                                if !self.check_signing_rate(&propagation_source) {
                                    warn!(req_id = %request_id, "X-C1: β membership-apply rate-limited");
                                    continue;
                                }
                                if !self.mark_signing_request_fresh(&request_id) {
                                    warn!(req_id = %request_id, "X-C1: duplicate β membership-apply request_id — dropped");
                                    continue;
                                }

                                info!(
                                    req_id = %request_id,
                                    from = %requester_peer_id,
                                    propagation = %propagation_source,
                                    "β membership-apply received — applying to local enclave"
                                );
                                let response = Self::handle_membership_apply(
                                    &local, &request_id, &payload).await;
                                // REQ-β3.2c-impl (D-1): retain the current membership
                                // tuple ONLY after this node's enclave accepted the
                                // apply, so any in-sync node (not just the driver) can
                                // serve a joining newcomer.
                                if matches!(&response, SigningMessage::Response { error: None, .. }) {
                                    if let Some(db) = self.db.as_ref() {
                                        Self::persist_retention(db, &payload).await;
                                    }
                                }
                                if let Err(e) = self.publish_signing(&response) {
                                    error!("failed to publish β membership-apply ack: {:#}", e);
                                }
                            }
                            Ok(SigningMessage::SpvBaselineApply {
                                request_id,
                                requester_peer_id,
                                proof_blob_hex,
                                bundle_hex,
                                fingerprints,
                                excluded_hex,
                            }) => {
                                // #131 AC-BASE-2″ P2-c: an SPV-baseline apply broadcast from
                                // the ceremony driver. Apply to THIS node's loopback enclave
                                // and publish an ack. handle_spv_baseline_apply targets
                                // localhost only (PerpClient O-L4 loopback guard inside), and
                                // the enclave re-verifies the proof + bundle before sealing,
                                // so nothing carried on the wire is trusted.
                                let local_opt = self.local_signer.clone();
                                let Some(local) = local_opt else {
                                    continue;
                                };

                                // X-C1: peer allowlist + rate limit + replay guard,
                                // mirroring the membership-apply path.
                                if let Some(ref allow) = self.member_peers {
                                    if !member_allowed(allow, &propagation_source, message.source.as_ref()) {
                                        warn!(
                                            req_id = %request_id,
                                            from = %propagation_source,
                                            "X-C1: #131 spv-baseline-apply from peer outside allowlist — dropped"
                                        );
                                        continue;
                                    }
                                }
                                if !self.check_signing_rate(&propagation_source) {
                                    warn!(req_id = %request_id, "X-C1: #131 spv-baseline-apply rate-limited");
                                    continue;
                                }
                                if !self.mark_signing_request_fresh(&request_id) {
                                    warn!(req_id = %request_id, "X-C1: duplicate #131 spv-baseline-apply request_id — dropped");
                                    continue;
                                }

                                info!(
                                    req_id = %request_id,
                                    from = %requester_peer_id,
                                    propagation = %propagation_source,
                                    "#131 spv-baseline-apply received — re-verifying + sealing custody floor locally"
                                );
                                let response = Self::handle_spv_baseline_apply(
                                    &local,
                                    &request_id,
                                    &proof_blob_hex,
                                    &bundle_hex,
                                    &fingerprints,
                                    &excluded_hex,
                                ).await;
                                if let Err(e) = self.publish_signing(&response) {
                                    error!("failed to publish #131 spv-baseline-apply ack: {:#}", e);
                                }
                            }
                            Err(e) => {
                                warn!("invalid signing msg from {}: {:#}", propagation_source, e);
                            }
                        }
                    } else if message.topic == events_topic_hash {
                        match serde_json::from_slice::<StateEvent>(&message.data) {
                            Ok(event) => {
                                if let Some(ref tx) = self.events_inbound_tx {
                                    if let Err(e) = tx.send(event).await {
                                        error!("failed to forward state event: {:#}", e);
                                    }
                                }
                            }
                            Err(e) => {
                                warn!("invalid state event from {}: {:#}", propagation_source, e);
                            }
                        }
                    } else if message.topic == peer_quote_topic_hash {
                        match serde_json::from_slice::<PeerQuoteMessage>(&message.data) {
                            Ok(msg) => {
                                if let Some(ref tx) = self.peer_quote_inbound_tx {
                                    if let Err(e) = tx.send(msg).await {
                                        error!("failed to forward peer-quote: {:#}", e);
                                    }
                                }
                            }
                            Err(e) => {
                                warn!("invalid peer-quote from {}: {:#}", propagation_source, e);
                            }
                        }
                    } else if message.topic == share_v2_topic_hash {
                        match serde_json::from_slice::<ShareEnvelopeV2Message>(&message.data) {
                            Ok(msg) => {
                                // F-5-P2P-L3: per-peer rate limit before any
                                // other work. Enforce BEFORE recipient filter
                                // so a flooding peer can't burn cycles.
                                if !self.check_share_v2_rate(&propagation_source) {
                                    warn!(
                                        from = %propagation_source,
                                        "F-5-P2P-L3: share-v2 rate-limited; message dropped"
                                    );
                                    continue;
                                }
                                // Recipient filter: if we know our ECDH pubkey,
                                // silently drop envelopes addressed to others.
                                let ShareEnvelopeV2Message::Deliver {
                                    ref recipient_pubkey,
                                    ref group_id,
                                    signer_id,
                                    ref envelope,
                                    ..
                                } = msg;
                                if let Some(ref local_pk) = self.local_ecdh_pubkey {
                                    if recipient_pubkey.to_lowercase() != *local_pk {
                                        continue;
                                    }
                                }
                                // F-5-P2P-L3: replay guard keyed on the unique
                                // share envelope identifier. ceremony_nonce
                                // comes from sgx_read_rand inside the sender's
                                // enclave, so collision under honest behaviour
                                // is cryptographically negligible.
                                let nonce = &envelope.ceremony_nonce;
                                let replay_key = format!("{group_id}:{signer_id}:{nonce}");
                                if !self.mark_share_v2_fresh(&replay_key) {
                                    warn!(
                                        from = %propagation_source,
                                        key = %replay_key,
                                        "F-5-P2P-L3: share-v2 replay dropped"
                                    );
                                    continue;
                                }
                                if let Some(ref tx) = self.share_v2_inbound_tx {
                                    if let Err(e) = tx.send(msg).await {
                                        error!("failed to forward share-v2: {:#}", e);
                                    }
                                }
                            }
                            Err(e) => {
                                warn!("invalid share-v2 from {}: {:#}", propagation_source, e);
                            }
                        }
                    } else if message.topic == bootstrap_topic_hash {
                        // β3.2c: forward bootstrap Request/Deliver to the join task,
                        // which drives export (Request) or import (Deliver) against
                        // the local enclave. The enclave enforces the peer-attest +
                        // AEAD binding, so this path carries no trust of its own.
                        match serde_json::from_slice::<BootstrapMessage>(&message.data) {
                            Ok(msg) => {
                                if let Some(ref tx) = self.bootstrap_inbound_tx {
                                    if let Err(e) = tx.send(msg).await {
                                        error!("failed to forward bootstrap msg: {:#}", e);
                                    }
                                }
                            }
                            Err(e) => {
                                warn!("invalid bootstrap msg from {}: {:#}", propagation_source, e);
                            }
                        }
                    } else if message.topic == dkg_step_topic_hash {
                        match serde_json::from_slice::<DkgStepMessage>(&message.data) {
                            Ok(msg) => {
                                // F-5-P2P-M1: per-peer rate limit before parsing /
                                // forwarding. Bounds spam.
                                if !self.check_dkg_step_rate(&propagation_source) {
                                    warn!(
                                        from = %propagation_source,
                                        "F-5-P2P-M1: dkg-step rate-limited; message dropped"
                                    );
                                    continue;
                                }
                                // F-5-P2P-M1: replay guard keyed on
                                // (ceremony_id, type_tag[, pid]). Identical
                                // messages within REPLAY_TTL are dropped at
                                // the dispatch layer before reaching
                                // run_follower's enclave-call path.
                                let replay_key = match &msg {
                                    DkgStepMessage::Round1Start { ceremony_id, .. } => {
                                        format!("{ceremony_id}:R1Start")
                                    }
                                    DkgStepMessage::Round1Done { ceremony_id, pid, .. } => {
                                        format!("{ceremony_id}:R1Done:{pid}")
                                    }
                                    DkgStepMessage::Round15Start { ceremony_id } => {
                                        format!("{ceremony_id}:R15Start")
                                    }
                                    DkgStepMessage::Round15Done { ceremony_id, pid } => {
                                        format!("{ceremony_id}:R15Done:{pid}")
                                    }
                                    DkgStepMessage::Round2Start { ceremony_id, .. } => {
                                        format!("{ceremony_id}:R2Start")
                                    }
                                    DkgStepMessage::Round2Done { ceremony_id, pid } => {
                                        format!("{ceremony_id}:R2Done:{pid}")
                                    }
                                    DkgStepMessage::FinalizeStart { ceremony_id } => {
                                        format!("{ceremony_id}:FinStart")
                                    }
                                    DkgStepMessage::FinalizeDone { ceremony_id, pid, .. } => {
                                        format!("{ceremony_id}:FinDone:{pid}")
                                    }
                                    DkgStepMessage::Abort { ceremony_id, pid, .. } => {
                                        format!("{ceremony_id}:Abort:{pid}")
                                    }
                                };
                                if !self.mark_dkg_step_fresh(&replay_key) {
                                    warn!(
                                        from = %propagation_source,
                                        key = %replay_key,
                                        "F-5-P2P-M1: dkg-step replay dropped"
                                    );
                                    continue;
                                }
                                if let Some(ref tx) = self.dkg_step_inbound_tx {
                                    if let Err(e) = tx.send(msg).await {
                                        error!("failed to forward dkg-step: {:#}", e);
                                    }
                                }
                            }
                            Err(e) => {
                                warn!("invalid dkg-step from {}: {:#}", propagation_source, e);
                            }
                        }
                    }
                }
                SwarmEvent::Behaviour(PerpBehaviourEvent::LogFetch(ev)) => {
                    self.on_log_fetch_event(ev);
                }
                SwarmEvent::Behaviour(PerpBehaviourEvent::LogHeadReport(ev)) => {
                    self.on_head_report_event(ev);
                }
                SwarmEvent::Behaviour(PerpBehaviourEvent::LogNack(ev)) => {
                    self.on_nack_event(ev);
                }
                SwarmEvent::Behaviour(PerpBehaviourEvent::LogXfer(ev)) => {
                    self.on_xfer_event(ev);
                }
                SwarmEvent::Behaviour(PerpBehaviourEvent::Identify(identify::Event::Received {
                    peer_id,
                    info,
                    ..
                })) => {
                    if !peer_in_cluster(&self.identify_protocol, &info.protocol_version) {
                        warn!(
                            peer = %peer_id,
                            theirs = %info.protocol_version,
                            ours = %self.identify_protocol,
                            "refusing peer from another cluster (identify namespace mismatch)"
                        );
                        let gs = &mut self.swarm.behaviour_mut().gossipsub;
                        gs.remove_explicit_peer(&peer_id);
                        gs.blacklist_peer(&peer_id);
                        let _ = self.swarm.disconnect_peer_id(peer_id);
                        continue;
                    }
                    info!(
                        peer = %peer_id,
                        protocol = %info.protocol_version,
                        "peer identified"
                    );
                    for addr in info.listen_addrs {
                        self.swarm
                            .behaviour_mut()
                            .gossipsub
                            .add_explicit_peer(&peer_id);
                        info!(peer = %peer_id, addr = %addr, "added gossipsub peer");
                    }
                }
                SwarmEvent::NewListenAddr { address, .. } => {
                    info!(addr = %address, "listening on");
                }
                SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                    self.peer_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    info!(peer = %peer_id, peers = self.peer_count.load(std::sync::atomic::Ordering::Relaxed), "connected");
                }
                SwarmEvent::ConnectionClosed { peer_id, .. } => {
                    self.peer_count.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                    warn!(peer = %peer_id, peers = self.peer_count.load(std::sync::atomic::Ordering::Relaxed), "disconnected");
                }
                _ => {}
            }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_log_reports_from_two_members_get_two_ids_other_topics_dedupe_by_content() {
        let log = gossipsub::IdentTopic::new(cluster_topic("ns", LOG_TOPIC)).hash();
        let orders = gossipsub::IdentTopic::new(cluster_topic("ns", ORDERS_TOPIC)).hash();
        let bound = [log.clone()];
        let (a, b) = (PeerId::random(), PeerId::random());
        let msg = |src: PeerId, topic: &gossipsub::TopicHash| gossipsub::Message {
            source: Some(src),
            data: b"the same view report".to_vec(),
            sequence_number: Some(1),
            topic: topic.clone(),
        };
        assert_ne!(
            gossipsub_message_id(&msg(a, &log), &bound),
            gossipsub_message_id(&msg(b, &log), &bound),
            "two members' identical view reports are two messages"
        );
        assert_eq!(
            gossipsub_message_id(&msg(a, &log), &bound),
            gossipsub_message_id(&msg(a, &log), &bound),
            "one author's report relayed twice is one message"
        );
        assert_eq!(
            gossipsub_message_id(&msg(a, &orders), &bound),
            gossipsub_message_id(&msg(b, &orders), &bound),
            "other topics keep content dedupe"
        );
    }

    #[test]
    fn a_member_message_needs_a_member_author_and_a_member_relay() {
        let (a, b, x) = (PeerId::random(), PeerId::random(), PeerId::random());
        let m: HashSet<PeerId> = [a, b].into_iter().collect();
        assert!(member_allowed(&m, &a, Some(&a)), "a member's own message");
        assert!(
            member_allowed(&m, &a, Some(&b)),
            "a member's message relayed by a member"
        );
        assert!(
            !member_allowed(&m, &a, Some(&x)),
            "an outsider's message relayed by a member"
        );
        assert!(
            !member_allowed(&m, &x, Some(&a)),
            "a member's message relayed by an outsider"
        );
        assert!(!member_allowed(&m, &a, None), "no signed author");
    }

    #[test]
    fn member_peers_parse_strictly() {
        let (a, b) = (PeerId::random(), PeerId::random());
        let got = parse_member_peers(&format!(" {a}, {b},,{a} ")).unwrap();
        assert_eq!(
            got,
            vec![a, b],
            "trimmed, empty items skipped, duplicates once"
        );
        assert!(
            parse_member_peers(&format!("{a},not-a-peer")).is_err(),
            "one bad id fails the whole list"
        );
        assert!(parse_member_peers("").unwrap().is_empty());
    }

    /// #131 §6: the UNL-policy apply crosses gossipsub, so a wrong serde tag would make
    /// every peer silently DROP it — the driver would report "applied on 1 node" forever
    /// and the cluster would keep diverging, with nothing in any log saying why. Pin the
    /// tag and the field names, and prove the value survives a round-trip.
    #[test]
    fn unl_status_wire_format_is_pinned() {
        // These tags travel between nodes. During a rolling deploy one side is old,
        // so a rename is a silent cross-version break: the peer fails to decode and
        // simply never answers, which this indicator would report as an absent node
        // rather than as its own bug.
        let req = SigningMessage::UnlStatusRequest {
            request_id: "unl-status-1".into(),
            requester_peer_id: "peer".into(),
        };
        let j: serde_json::Value = serde_json::to_value(&req).unwrap();
        assert_eq!(j["type"], "unl_status_request");
        assert_eq!(j["request_id"], "unl-status-1");

        let resp = SigningMessage::UnlStatusResponse {
            request_id: "unl-status-1".into(),
            signer_xrpl_address: "rNode".into(),
            unl_epoch: 1,
            digest_hex: "ab".repeat(32),
            pinned_ledger_seq: 20591293,
            live_validators: 6,
            error: None,
        };
        let j: serde_json::Value = serde_json::to_value(&resp).unwrap();
        assert_eq!(j["type"], "unl_status_response");
        assert_eq!(j["pinned_ledger_seq"], 20591293);
        // Round-trips through the same path the run loop uses.
        let back: SigningMessage =
            serde_json::from_slice(&serde_json::to_vec(&resp).unwrap()).unwrap();
        match back {
            SigningMessage::UnlStatusResponse {
                pinned_ledger_seq,
                live_validators,
                ..
            } => {
                assert_eq!(pinned_ledger_seq, 20591293);
                assert_eq!(live_validators, 6);
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }

    #[test]
    fn unl_policy_apply_payload_wire_format() {
        let p = MembershipApplyPayload::UnlPolicy {
            escrow_hex: "aa".repeat(20),
            proposed_epoch: 7,
            prev_unl_hash_hex: "bb".repeat(32),
            pinned_ledger_seq: 20_591_293,
            quorum_num: 5,
            quorum_den: 6,
            quorum_bundle_hex: "cc".repeat(8),
            descriptor_sigs_hex: "dd".repeat(64),
        };
        let json = serde_json::to_value(&p).expect("serialize");
        assert_eq!(json["op"], "unl_policy", "tag must stay `unl_policy`");
        assert_eq!(json["descriptor_sigs_hex"], "dd".repeat(64));
        assert_eq!(json["pinned_ledger_seq"], 20_591_293);
        assert_eq!(json["quorum_num"], 5);

        let back: MembershipApplyPayload = serde_json::from_value(json).expect("deserialize");
        match back {
            MembershipApplyPayload::UnlPolicy {
                proposed_epoch,
                pinned_ledger_seq,
                quorum_num,
                quorum_den,
                ..
            } => {
                assert_eq!(proposed_epoch, 7);
                assert_eq!(pinned_ledger_seq, 20_591_293);
                assert_eq!((quorum_num, quorum_den), (5, 6));
            }
            other => panic!("round-trip changed the variant: {other:?}"),
        }
    }

    #[test]
    fn order_batch_serialization() {
        let batch = OrderBatch {
            seq_num: 1,
            orders: vec![OrderMessage {
                order_id: 42,
                user_id: "rAlice".into(),
                side: "long".into(),
                order_type: "limit".into(),
                price: "0.55000000".into(),
                size: "100.00000000".into(),
                leverage: 5,
                status: "filled".into(),
                authorization: None, // test fixture: an UNVERIFIED order, which is what a receiver must refuse
                fills: vec![FillMessage {
                    trade_id: 1,
                    maker_order_id: 10,
                    taker_order_id: 42,
                    maker_user_id: "rBob".into(),
                    price: "0.55000000".into(),
                    size: "100.00000000".into(),
                    taker_side: "long".into(),
                }],
            }],
            state_hash: "abc123".into(),
            timestamp: 1743500000,
            sequencer_id: "12D3KooW...".into(),
        };

        let json = serde_json::to_string(&batch).unwrap();
        let decoded: OrderBatch = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.seq_num, 1);
        assert_eq!(decoded.orders.len(), 1);
        assert_eq!(decoded.orders[0].fills.len(), 1);
        assert_eq!(decoded.sequencer_id, "12D3KooW...");
    }

    #[test]
    fn sequencer_id_preserved_in_batch() {
        let batch = OrderBatch {
            seq_num: 42,
            orders: vec![],
            state_hash: "hash".into(),
            timestamp: 0,
            sequencer_id: "/ip4/0.0.0.0/tcp/4001:p0".into(),
        };
        let json = serde_json::to_string(&batch).unwrap();
        let decoded: OrderBatch = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.sequencer_id, "/ip4/0.0.0.0/tcp/4001:p0");
        assert!(!decoded.sequencer_id.is_empty());
    }

    // ── X-C1 signing-policy tests ───────────────────────────────
    //
    // The signer below is one of the testnet multisig members. We never
    // decode its seed here — only the address, so `decode_xrpl_address`
    // matches what `multi_signing_hash` expects.
    fn test_local_signer() -> LocalSigner {
        LocalSigner {
            enclave_url: "https://127.0.0.1:9088/v1".into(),
            address: "0xdeadbeef".into(),
            session_key: "0x00".into(),
            compressed_pubkey: "02aa".into(),
            xrpl_address: "rNrjh1KGZk2jBR3wPfAQnoidtFFYQKbQn2".into(),
        }
    }

    // Valid XRPL base58check r-addresses — "rEscrow..." would fail the
    // base58 alphabet check inside multi_signing_hash and blow up the
    // good-tx test before it reaches the assertion.
    const TEST_ESCROW: &str = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
    /// β4 Thread A: stand-in for the β1 quorum bundle the governance signing
    /// path requires. Opaque to the orchestrator — the ENCLAVE verifies it.
    const TEST_BUNDLE_HEX: &str = "beefcafe";
    const TEST_DESTINATION: &str = "rN7n7otQDd6FczFgLdSqtcsAUxDkw6fzRH";
    const TEST_ATTACKER: &str = "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe";

    fn good_tx() -> serde_json::Value {
        serde_json::json!({
            "TransactionType": "Payment",
            "Account": TEST_ESCROW,
            "Destination": TEST_DESTINATION,
            "Amount": "1000000",
            "Fee": "36",
            "Sequence": 1,
            "SigningPubKey": "",
        })
    }

    fn signer_acct_id_hex() -> String {
        let id =
            crate::xrpl_signer::decode_xrpl_address(&test_local_signer().xrpl_address).unwrap();
        hex::encode(id)
    }

    #[test]
    fn policy_rejects_when_escrow_not_configured() {
        let err = P2PNode::validate_signing_policy(
            &test_local_signer(),
            None,
            &good_tx(),
            &signer_acct_id_hex(),
        )
        .unwrap_err();
        assert!(err.contains("escrow"), "got: {err}");
    }

    #[test]
    fn policy_rejects_disallowed_tx_type() {
        let mut tx = good_tx();
        tx["TransactionType"] = serde_json::json!("SetRegularKey");
        let err = P2PNode::validate_signing_policy(
            &test_local_signer(),
            Some(TEST_ESCROW),
            &tx,
            &signer_acct_id_hex(),
        )
        .unwrap_err();
        assert!(err.contains("disallowed TransactionType"), "got: {err}");
    }

    #[test]
    fn policy_rejects_wrong_account() {
        let mut tx = good_tx();
        tx["Account"] = serde_json::json!(TEST_ATTACKER);
        let err = P2PNode::validate_signing_policy(
            &test_local_signer(),
            Some(TEST_ESCROW),
            &tx,
            &signer_acct_id_hex(),
        )
        .unwrap_err();
        assert!(
            err.contains("does not match configured escrow"),
            "got: {err}"
        );
    }

    #[test]
    fn policy_rejects_destination_equal_to_escrow() {
        let mut tx = good_tx();
        tx["Destination"] = serde_json::json!(TEST_ESCROW);
        let err = P2PNode::validate_signing_policy(
            &test_local_signer(),
            Some(TEST_ESCROW),
            &tx,
            &signer_acct_id_hex(),
        )
        .unwrap_err();
        assert!(err.contains("self-loop"), "got: {err}");
    }

    #[test]
    fn policy_rejects_signing_pubkey_nonempty() {
        let mut tx = good_tx();
        tx["SigningPubKey"] = serde_json::json!("02abc...");
        let err = P2PNode::validate_signing_policy(
            &test_local_signer(),
            Some(TEST_ESCROW),
            &tx,
            &signer_acct_id_hex(),
        )
        .unwrap_err();
        assert!(err.contains("SigningPubKey must be empty"), "got: {err}");
    }

    #[test]
    fn policy_rejects_foreign_signer_account_id() {
        // An account_id that doesn't match the local signer's xrpl_address.
        let foreign = hex::encode([0x11u8; 20]);
        let err = P2PNode::validate_signing_policy(
            &test_local_signer(),
            Some(TEST_ESCROW),
            &good_tx(),
            &foreign,
        )
        .unwrap_err();
        assert!(err.contains("does not match local signer"), "got: {err}");
    }

    #[test]
    fn policy_accepts_good_tx_and_returns_stable_hash() {
        let h1 = P2PNode::validate_signing_policy(
            &test_local_signer(),
            Some(TEST_ESCROW),
            &good_tx(),
            &signer_acct_id_hex(),
        )
        .unwrap();
        let h2 = P2PNode::validate_signing_policy(
            &test_local_signer(),
            Some(TEST_ESCROW),
            &good_tx(),
            &signer_acct_id_hex(),
        )
        .unwrap();
        assert_eq!(h1, h2, "multi_signing_hash must be deterministic");
    }

    // The replay and rate-limit methods touch `P2PNode` directly. We
    // can't trivially construct a real `P2PNode` in a unit test (needs
    // a tokio swarm), but the logic is small enough to test by building
    // the maps in the same shape and asserting invariants on a minimal
    // harness.

    #[test]
    fn replay_guard_rejects_duplicate() {
        let mut seen: HashMap<String, Instant> = HashMap::new();
        let now = Instant::now();
        seen.insert("abc".into(), now);

        let is_fresh = !seen.contains_key("abc");
        assert!(!is_fresh);
        let is_fresh2 = !seen.contains_key("def");
        assert!(is_fresh2);
    }

    #[test]
    fn rate_limit_queue_drops_old_entries() {
        use std::collections::VecDeque;
        let mut q: VecDeque<Instant> = VecDeque::new();
        let now = Instant::now();
        q.push_back(now - Duration::from_secs(120));
        q.push_back(now - Duration::from_secs(30));
        q.push_back(now);

        while let Some(front) = q.front() {
            if now.duration_since(*front) >= SIGNING_RATE_WINDOW {
                q.pop_front();
            } else {
                break;
            }
        }
        // The 120s-old entry must be evicted; the 30s-old one stays.
        assert_eq!(q.len(), 2);
    }

    // ── Phase 2.2 SignerListSet policy tests ────────────────────
    //
    // These cover `validate_signerlist_set_specific` plus the
    // dispatcher's universal-check interaction (Account binding,
    // SigningPubKey, signer-identity). One mutation per test, every
    // other field valid — the audit-bar pattern that locks each
    // constraint behind its own assertion.
    //
    // Addresses below are real XRPL r-addresses (base58check valid).
    // None correspond to live escrow accounts.
    const SLS_ENTRY_A: &str = "rN7n7otQDd6FczFgLdSqtcsAUxDkw6fzRH";
    const SLS_ENTRY_B: &str = "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe";
    const SLS_ENTRY_C: &str = "rNrjh1KGZk2jBR3wPfAQnoidtFFYQKbQn2";
    const SLS_ENTRY_D: &str = "rwoAC7KZD3UYtzpWSB4jQUt1qvQjhqXTUn";

    fn signer_entry(addr: &str, weight: u32) -> serde_json::Value {
        serde_json::json!({
            "SignerEntry": {"Account": addr, "SignerWeight": weight}
        })
    }

    /// Canonical 3-of-3 SignerListSet. Used as the base every negative
    /// test mutates one field of.
    fn good_signerlist_tx() -> serde_json::Value {
        serde_json::json!({
            "TransactionType": "SignerListSet",
            "Account": TEST_ESCROW,
            "Fee": "12000",
            "Sequence": 1,
            "LastLedgerSequence": 500,
            "SigningPubKey": "",
            "SignerQuorum": 3,
            "SignerEntries": [
                signer_entry(SLS_ENTRY_A, 1),
                signer_entry(SLS_ENTRY_B, 1),
                signer_entry(SLS_ENTRY_C, 1),
            ],
        })
    }

    fn run_policy(tx: &serde_json::Value) -> Result<[u8; 32], String> {
        P2PNode::validate_signing_policy(
            &test_local_signer(),
            Some(TEST_ESCROW),
            tx,
            &signer_acct_id_hex(),
        )
    }

    // ── Positive cases ──────────────────────────────────────────

    #[test]
    fn signerlist_accepts_3of3() {
        let h = run_policy(&good_signerlist_tx()).expect("3-of-3 must pass");
        assert_eq!(h.len(), 32);
    }

    #[test]
    fn signerlist_accepts_2of3() {
        let mut tx = good_signerlist_tx();
        tx["SignerQuorum"] = serde_json::json!(2);
        run_policy(&tx).expect("2-of-3 must pass");
    }

    #[test]
    fn signerlist_accepts_3of4() {
        let mut tx = good_signerlist_tx();
        tx["SignerQuorum"] = serde_json::json!(3);
        tx["SignerEntries"] = serde_json::json!([
            signer_entry(SLS_ENTRY_A, 1),
            signer_entry(SLS_ENTRY_B, 1),
            signer_entry(SLS_ENTRY_C, 1),
            signer_entry(SLS_ENTRY_D, 1),
        ]);
        run_policy(&tx).expect("3-of-4 must pass");
    }

    #[test]
    fn signerlist_accepts_max_size_3of8() {
        let mut tx = good_signerlist_tx();
        // 8 distinct r-addresses (recycle the 4 we have via offsets in
        // the alphabet — these are also real valid XRPL addresses).
        tx["SignerEntries"] = serde_json::json!([
            signer_entry("rN7n7otQDd6FczFgLdSqtcsAUxDkw6fzRH", 1),
            signer_entry("rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe", 1),
            signer_entry("rNrjh1KGZk2jBR3wPfAQnoidtFFYQKbQn2", 1),
            signer_entry("rwoAC7KZD3UYtzpWSB4jQUt1qvQjhqXTUn", 1),
            signer_entry("rKe1hu3iRvyRnJB4xHBMXvzEwsnXTHMxnJ", 1),
            signer_entry("rL3LYCP6gkduRoiD9pB6KDEUyNVPXeDo2j", 1),
            signer_entry("rJWSAM1cHSfwDrSnA1qyJbnEaSaAvJNp18", 1),
            signer_entry("rBWt8nw2DGpJoh3qUyTkNAiRjW7C3Ds7ti", 1),
        ]);
        tx["SignerQuorum"] = serde_json::json!(3);
        run_policy(&tx).expect("3-of-8 must pass");
    }

    // ── Universal-check rejections (apply to SignerListSet, too) ───

    #[test]
    fn signerlist_rejects_account_not_escrow() {
        let mut tx = good_signerlist_tx();
        tx["Account"] = serde_json::json!(TEST_ATTACKER);
        let err = run_policy(&tx).unwrap_err();
        assert!(
            err.contains("does not match configured escrow"),
            "got: {err}"
        );
    }

    #[test]
    fn signerlist_rejects_signing_pubkey_nonempty() {
        let mut tx = good_signerlist_tx();
        tx["SigningPubKey"] = serde_json::json!("02abc...");
        let err = run_policy(&tx).unwrap_err();
        assert!(err.contains("SigningPubKey must be empty"), "got: {err}");
    }

    // ── SignerListSet-specific rejections ───────────────────────

    #[test]
    fn signerlist_rejects_quorum_zero() {
        let mut tx = good_signerlist_tx();
        tx["SignerQuorum"] = serde_json::json!(0);
        let err = run_policy(&tx).unwrap_err();
        assert!(err.contains("SignerQuorum 0 outside"), "got: {err}");
    }

    #[test]
    fn signerlist_rejects_quorum_one() {
        let mut tx = good_signerlist_tx();
        tx["SignerQuorum"] = serde_json::json!(1);
        let err = run_policy(&tx).unwrap_err();
        assert!(err.contains("SignerQuorum 1 outside"), "got: {err}");
    }

    #[test]
    fn signerlist_rejects_quorum_exceeds_n() {
        let mut tx = good_signerlist_tx();
        tx["SignerQuorum"] = serde_json::json!(4); // N=3
        let err = run_policy(&tx).unwrap_err();
        assert!(err.contains("SignerQuorum 4 outside"), "got: {err}");
    }

    #[test]
    fn signerlist_rejects_weight_zero() {
        let mut tx = good_signerlist_tx();
        tx["SignerEntries"][0] = signer_entry(SLS_ENTRY_A, 0);
        let err = run_policy(&tx).unwrap_err();
        assert!(
            err.contains("SignerWeight must be 1") && err.contains("got 0"),
            "got: {err}"
        );
    }

    #[test]
    fn signerlist_rejects_weight_two() {
        let mut tx = good_signerlist_tx();
        tx["SignerEntries"][0] = signer_entry(SLS_ENTRY_A, 2);
        let err = run_policy(&tx).unwrap_err();
        assert!(
            err.contains("SignerWeight must be 1") && err.contains("got 2"),
            "got: {err}"
        );
    }

    #[test]
    fn signerlist_rejects_duplicate_account() {
        let mut tx = good_signerlist_tx();
        tx["SignerEntries"][2] = signer_entry(SLS_ENTRY_A, 1); // duplicates [0]
        let err = run_policy(&tx).unwrap_err();
        assert!(err.contains("duplicate SignerEntries"), "got: {err}");
    }

    #[test]
    fn signerlist_rejects_too_few_entries_2() {
        let mut tx = good_signerlist_tx();
        tx["SignerEntries"] =
            serde_json::json!([signer_entry(SLS_ENTRY_A, 1), signer_entry(SLS_ENTRY_B, 1),]);
        tx["SignerQuorum"] = serde_json::json!(2);
        let err = run_policy(&tx).unwrap_err();
        assert!(err.contains("length 2 outside"), "got: {err}");
    }

    #[test]
    fn signerlist_rejects_too_many_entries_9() {
        let mut tx = good_signerlist_tx();
        let nine: Vec<serde_json::Value> = [
            "rN7n7otQDd6FczFgLdSqtcsAUxDkw6fzRH",
            "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe",
            "rNrjh1KGZk2jBR3wPfAQnoidtFFYQKbQn2",
            "rwoAC7KZD3UYtzpWSB4jQUt1qvQjhqXTUn",
            "rKe1hu3iRvyRnJB4xHBMXvzEwsnXTHMxnJ",
            "rL3LYCP6gkduRoiD9pB6KDEUyNVPXeDo2j",
            "rJWSAM1cHSfwDrSnA1qyJbnEaSaAvJNp18",
            "rBWt8nw2DGpJoh3qUyTkNAiRjW7C3Ds7ti",
            "rnzQC8HNEcgVHd8y8jb7PWDDJZ5Vd1P9WQ",
        ]
        .iter()
        .map(|a| signer_entry(a, 1))
        .collect();
        tx["SignerEntries"] = serde_json::json!(nine);
        let err = run_policy(&tx).unwrap_err();
        assert!(err.contains("length 9 outside"), "got: {err}");
    }

    #[test]
    fn signerlist_rejects_malformed_account() {
        let mut tx = good_signerlist_tx();
        tx["SignerEntries"][0] = serde_json::json!({
            "SignerEntry": {"Account": "not-an-r-address", "SignerWeight": 1}
        });
        let err = run_policy(&tx).unwrap_err();
        assert!(err.contains("invalid r-address"), "got: {err}");
    }

    #[test]
    fn signerlist_rejects_extra_top_level_field() {
        let mut tx = good_signerlist_tx();
        tx.as_object_mut()
            .unwrap()
            .insert("RegularKey".into(), serde_json::json!("rXXXXX"));
        let err = run_policy(&tx).unwrap_err();
        assert!(err.contains("disallowed top-level field"), "got: {err}");
    }

    #[test]
    fn signerlist_rejects_extra_signer_entry_field() {
        let mut tx = good_signerlist_tx();
        tx["SignerEntries"][0] = serde_json::json!({
            "SignerEntry": {
                "Account": SLS_ENTRY_A,
                "SignerWeight": 1,
                "WalletLocator": "00".repeat(32),
            }
        });
        let err = run_policy(&tx).unwrap_err();
        assert!(err.contains("disallowed field WalletLocator"), "got: {err}");
    }

    #[test]
    fn signerlist_rejects_missing_inner_account() {
        let mut tx = good_signerlist_tx();
        tx["SignerEntries"][0] = serde_json::json!({
            "SignerEntry": {"SignerWeight": 1}
        });
        let err = run_policy(&tx).unwrap_err();
        assert!(err.contains("missing Account"), "got: {err}");
    }

    #[test]
    fn signerlist_rejects_wrong_outer_wrapper_key() {
        let mut tx = good_signerlist_tx();
        tx["SignerEntries"][0] = serde_json::json!({
            "NotSignerEntry": {"Account": SLS_ENTRY_A, "SignerWeight": 1}
        });
        let err = run_policy(&tx).unwrap_err();
        assert!(
            err.contains("must wrap a single \"SignerEntry\" key"),
            "got: {err}"
        );
    }

    #[test]
    fn signerlist_rejects_signerlist_id_nonzero() {
        let mut tx = good_signerlist_tx();
        tx.as_object_mut()
            .unwrap()
            .insert("SignerListID".into(), serde_json::json!(1));
        let err = run_policy(&tx).unwrap_err();
        assert!(err.contains("SignerListID must be 0"), "got: {err}");
    }

    #[test]
    fn signerlist_rejects_flags_nonzero() {
        let mut tx = good_signerlist_tx();
        tx["Flags"] = serde_json::json!(0x80000000u64);
        let err = run_policy(&tx).unwrap_err();
        assert!(err.contains("Flags must be 0"), "got: {err}");
    }

    #[test]
    fn signerlist_rejects_missing_sequence() {
        let mut tx = good_signerlist_tx();
        tx.as_object_mut().unwrap().remove("Sequence");
        let err = run_policy(&tx).unwrap_err();
        assert!(err.contains("Sequence"), "got: {err}");
    }

    #[test]
    fn signerlist_rejects_missing_fee() {
        let mut tx = good_signerlist_tx();
        tx.as_object_mut().unwrap().remove("Fee");
        let err = run_policy(&tx).unwrap_err();
        assert!(err.contains("missing Fee"), "got: {err}");
    }

    #[test]
    fn signerlist_rejects_fee_below_minimum() {
        let mut tx = good_signerlist_tx();
        tx["Fee"] = serde_json::json!("11999");
        let err = run_policy(&tx).unwrap_err();
        assert!(err.contains("below multisig minimum"), "got: {err}");
    }

    #[test]
    fn signerlist_accepts_a_lastledgersequence() {
        let mut tx = good_signerlist_tx();
        tx.as_object_mut().unwrap().insert(
            "LastLedgerSequence".into(),
            serde_json::json!(99_999_999u64),
        );
        run_policy(&tx).expect("LastLedgerSequence is allowed");
    }

    #[test]
    fn signerlist_rejects_a_missing_or_zero_lastledgersequence() {
        let mut tx = good_signerlist_tx();
        tx.as_object_mut().unwrap().remove("LastLedgerSequence");
        let err = run_policy(&tx).unwrap_err();
        assert!(err.contains("LastLedgerSequence"), "got: {err}");
        tx.as_object_mut()
            .unwrap()
            .insert("LastLedgerSequence".into(), serde_json::json!(0u64));
        let err = run_policy(&tx).unwrap_err();
        assert!(err.contains("LastLedgerSequence"), "got: {err}");
    }

    #[test]
    fn signerlist_rejects_fee_above_maximum() {
        let mut tx = good_signerlist_tx();
        tx["Fee"] = serde_json::json!("20000");
        run_policy(&tx).expect("the maximum itself is allowed");
        tx["Fee"] = serde_json::json!("20001");
        let err = run_policy(&tx).unwrap_err();
        assert!(
            err.contains("above the SignerListSet maximum"),
            "got: {err}"
        );
        tx["Fee"] = serde_json::json!("100000000000");
        let err = run_policy(&tx).unwrap_err();
        assert!(
            err.contains("above the SignerListSet maximum"),
            "got: {err}"
        );
    }

    #[test]
    fn signerlist_accepts_optional_networkid() {
        let mut tx = good_signerlist_tx();
        tx.as_object_mut()
            .unwrap()
            .insert("NetworkID".into(), serde_json::json!(1u64));
        run_policy(&tx).expect("NetworkID is allowed");
    }

    /// Sanity: `multi_signing_hash` is deterministic for SignerListSet
    /// just as it is for Payment — same input → same hash.
    #[test]
    fn signerlist_hash_is_deterministic() {
        let h1 = run_policy(&good_signerlist_tx()).unwrap();
        let h2 = run_policy(&good_signerlist_tx()).unwrap();
        assert_eq!(h1, h2);
    }

    /// Different membership → different hash. Locks down that tweaks
    /// in SignerEntries actually flow into the hash (codec wires
    /// `SignerEntries` correctly).
    #[test]
    fn signerlist_hash_changes_on_entries_change() {
        let h1 = run_policy(&good_signerlist_tx()).unwrap();
        let mut tx = good_signerlist_tx();
        tx["SignerEntries"][0] = signer_entry(SLS_ENTRY_D, 1);
        let h2 = run_policy(&tx).unwrap();
        assert_ne!(h1, h2);
    }

    // ── Phase 2.2-B wire-level integration tests ─────────────────
    //
    // These exercise `handle_signing_request` end-to-end against a real
    // axum mock server, hitting the same code path production traffic
    // takes when a SigningMessage::Request lands on a peer's run loop.
    // Coverage goals (Audit re-audit-4 Appendix B/C bar):
    //
    //   1. Wire shape — a SignerListSet tx survives serde round-trip
    //      through SigningMessage::Request unchanged; the receiver's
    //      policy gets the exact JSON the requester sent.
    //   2. Policy fires before the enclave is contacted — a malformed
    //      tx never leaves a hash hitting `/pool/sign`.
    //   3. On policy pass, the receiver's enclave HTTP call carries the
    //      hex of `multi_signing_hash(tx, signer_account_id)` and the
    //      Response carries DER-encoded signature back to the caller.
    //
    // The mock enclave returns a deterministic fake `r`/`s` so the test
    // can assert exact DER bytes; the production
    // `xrpl_signer::der_encode_signature` is exercised verbatim.

    use axum::{routing::post, Json, Router};
    use serde_json::Value as JsonValue;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// β4 Thread A wire contract (AC-β4-A2): the enclave receives the
    /// for-signing BLOB and re-derives the hash itself — a digest must never
    /// reach it again. Asserting `hash` is absent turns any regression back to
    /// hash-on-the-wire into a test failure. `require_bundle` additionally
    /// enforces AC-β4-A1 on the governance route.
    /// `require_claim` is the value path: a Payment body must carry the withdrawal claim
    /// the co-signing enclave checks against its own state. Before 2026-09-25 it carried
    /// only the blob and the enclave signed it blind, so this assertion is the wire-level
    /// half of that fix — without it the body could quietly lose the fields again.
    // ── part-2: a validator verifies a replicated order for ITSELF ────────────────
    //
    // Real keypair, real ECDSA, real DER — the scheme the client actually uses. A stubbed
    // signature would test the plumbing and nothing about whether we can tell a genuine
    // order from one the sequencer wrote.
    fn signed_order_msg(
        user: &str,
        side: &str,
        size: &str,
        price: &str,
        leverage: u32,
    ) -> (OrderMessage, String) {
        use k256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
        use k256::elliptic_curve::rand_core::OsRng;
        use sha2::{Digest, Sha256};

        let sk = SigningKey::random(&mut OsRng);
        let pubkey_bytes = sk.verifying_key().to_sec1_bytes();
        let address = if user.is_empty() {
            crate::auth::pubkey_to_xrpl_address(&pubkey_bytes)
        } else {
            user.to_string()
        };
        let signer_address = crate::auth::pubkey_to_xrpl_address(&pubkey_bytes);

        let body = serde_json::json!({
            "user_id": signer_address, "side": side, "type": "limit",
            "price": price, "size": size, "leverage": leverage,
        })
        .to_string();
        let ts = "1758800000".to_string();
        let mut h = Sha256::new();
        h.update(body.as_bytes());
        h.update(ts.as_bytes());
        let (sig, _): (Signature, _) = sk.sign_prehash(&h.finalize()).unwrap();

        let binding = crate::auth::OrderSignatureBinding {
            signed_body_hex: hex::encode(body.as_bytes()),
            signature_hex: hex::encode(sig.to_der()),
            timestamp: ts,
            signer_address: signer_address.clone(),
            signer_pubkey_hex: hex::encode(&pubkey_bytes),
        };
        let msg = OrderMessage {
            order_id: 1,
            user_id: address,
            side: side.to_string(),
            order_type: "Limit".to_string(),
            price: price.to_string(),
            size: size.to_string(),
            leverage,
            status: "Open".to_string(),
            fills: vec![],
            authorization: Some(WireOrderAuthorization::ClientSigned(binding)),
        };
        (msg, signer_address)
    }

    #[test]
    fn a_genuinely_signed_order_verifies() {
        let (msg, _) = signed_order_msg("", "long", "10.0", "0.55", 3);
        verify_replicated_order(&msg, NO_VAULTS)
            .expect("a real signature over these terms must verify");
    }

    #[test]
    fn an_order_with_no_authorization_is_refused() {
        let (mut msg, _) = signed_order_msg("", "long", "10.0", "0.55", 3);
        msg.authorization = None;
        let e = verify_replicated_order(&msg, NO_VAULTS).unwrap_err();
        assert!(e.contains("UNVERIFIED"), "got: {e}");
    }

    /// The testnet cluster's actual configuration: no vault singleton on any node.
    const NO_VAULTS: &[String] = &[];

    #[test]
    fn a_vault_quote_from_a_configured_vault_is_accepted() {
        let (mut msg, _) = signed_order_msg("", "long", "10.0", "0.55", 3);
        msg.user_id = "vault:mm".to_string();
        msg.authorization = Some(WireOrderAuthorization::ProtocolVault);
        let configured = vec!["vault:mm".to_string()];
        verify_replicated_order(&msg, &configured)
            .expect("a quote from a vault this node runs is allowed for now");
    }

    // The label is free for the sequencer to write, so it must not be the whole check.
    // A node with no vault configured — which is every node on the testnet cluster today —
    // refuses every ProtocolVault order.
    #[test]
    fn a_vault_quote_from_an_unconfigured_vault_is_refused() {
        let (mut msg, _) = signed_order_msg("", "long", "10.0", "0.55", 3);
        msg.user_id = "vault:mm".to_string();
        msg.authorization = Some(WireOrderAuthorization::ProtocolVault);
        let e = verify_replicated_order(&msg, NO_VAULTS).unwrap_err();
        assert!(
            e.contains("not a vault this node has configured"),
            "got: {e}"
        );

        // ...and configuring a DIFFERENT vault does not admit this one.
        let other = vec!["vault:dn".to_string()];
        verify_replicated_order(&msg, &other)
            .expect_err("a quote labelled for another vault must not be admitted");
    }

    #[test]
    fn a_signature_from_someone_else_is_refused() {
        let (mut msg, _) = signed_order_msg("", "long", "10.0", "0.55", 3);
        msg.user_id = "rSomeoneElseEntirely".to_string();
        let e = verify_replicated_order(&msg, NO_VAULTS).unwrap_err();
        assert!(e.contains("not the order owner"), "got: {e}");
    }

    #[test]
    fn a_tampered_signature_is_refused() {
        let (mut msg, _) = signed_order_msg("", "long", "10.0", "0.55", 3);
        let Some(WireOrderAuthorization::ClientSigned(b)) = msg.authorization.as_mut() else {
            panic!("fixture must be client-signed");
        };
        // Flip the last byte of the DER signature. Proves this function really calls the
        // signature check and does not just read the binding's self-reported fields.
        let mut raw = hex::decode(&b.signature_hex).unwrap();
        *raw.last_mut().unwrap() ^= 0x01;
        b.signature_hex = hex::encode(raw);
        verify_replicated_order(&msg, NO_VAULTS).expect_err("a tampered signature must not verify");
    }

    // The binding's own metadata is sequencer-editable too: making signer_address agree
    // with the order while the SIGNED body names someone else must not get through.
    #[test]
    fn a_body_naming_a_different_user_is_refused() {
        use k256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
        use k256::elliptic_curve::rand_core::OsRng;
        use sha2::{Digest, Sha256};

        let sk = SigningKey::random(&mut OsRng);
        let pubkey_bytes = sk.verifying_key().to_sec1_bytes();
        let signer = crate::auth::pubkey_to_xrpl_address(&pubkey_bytes);
        let body = serde_json::json!({
            "user_id": "rVictimAccountOfSomeoneElse", "side": "long", "type": "limit",
            "price": "0.55", "size": "10.0", "leverage": 3u32,
        })
        .to_string();
        let ts = "1758800000".to_string();
        let mut h = Sha256::new();
        h.update(body.as_bytes());
        h.update(ts.as_bytes());
        let (sig, _): (Signature, _) = sk.sign_prehash(&h.finalize()).unwrap();

        let (mut msg, _) = signed_order_msg("", "long", "10.0", "0.55", 3);
        msg.user_id = signer.clone();
        msg.authorization = Some(WireOrderAuthorization::ClientSigned(
            crate::auth::OrderSignatureBinding {
                signed_body_hex: hex::encode(body.as_bytes()),
                signature_hex: hex::encode(sig.to_der()),
                timestamp: ts,
                signer_address: signer,
                signer_pubkey_hex: hex::encode(&pubkey_bytes),
            },
        ));
        let e = verify_replicated_order(&msg, NO_VAULTS).unwrap_err();
        assert!(e.contains("names a different user"), "got: {e}");
    }

    // Wire compatibility, stated as a test rather than assumed: a batch published by an
    // OLD sequencer has no `authorization` field at all. It must still decode — and then
    // be refused — rather than failing to parse into something we silently ignore.
    #[test]
    fn an_old_batch_without_the_field_decodes_and_is_then_refused() {
        let json = r#"{
            "order_id": 7, "user_id": "rOldSequencerOrder", "side": "long",
            "order_type": "Limit", "price": "0.55", "size": "10.0",
            "leverage": 3, "status": "Open", "fills": []
        }"#;
        let msg: OrderMessage = serde_json::from_str(json).expect("old wire form must decode");
        assert!(msg.authorization.is_none());
        let e = verify_replicated_order(&msg, NO_VAULTS).unwrap_err();
        assert!(e.contains("UNVERIFIED"), "got: {e}");
    }

    // THE ones that matter: a real signature lifted onto DIFFERENT terms. Without the
    // terms bind, the sequencer could attach a genuine binding from a small order to a
    // large one and every other check would pass.
    #[test]
    fn a_real_signature_does_not_authorise_different_terms() {
        /// A field to tamper with, how to tamper with it, and the refusal it must draw.
        type TermMutation = (&'static str, fn(&mut OrderMessage), &'static str);
        let cases: [TermMutation; 4] = [
            (
                "size",
                |m| m.size = "999.0".into(),
                "signed size does not match",
            ),
            (
                "price",
                |m| m.price = "0.99".into(),
                "signed price does not match",
            ),
            ("side", |m| m.side = "short".into(), "!= replicated side"),
            (
                "leverage",
                |m| m.leverage = 20,
                "signed leverage does not match",
            ),
        ];
        for (field, mutate, expected) in cases {
            let (mut msg, _) = signed_order_msg("", "long", "10.0", "0.55", 3);
            mutate(&mut msg);
            let e = match verify_replicated_order(&msg, NO_VAULTS) {
                Ok(()) => panic!("{field}: a changed term must not verify"),
                Err(e) => e,
            };
            assert!(e.contains(expected), "{field}: got {e}");
        }
    }

    fn assert_typed_sign_body_full(body: &JsonValue, require_bundle: bool, require_claim: bool) {
        if require_claim {
            assert!(
                body["user_id"].as_str().is_some_and(|u| !u.is_empty()),
                "value signing must name the user whose balance this Payment spends"
            );
            let amt = body["amount_fp8"].as_str().unwrap_or("");
            assert!(
                !amt.is_empty() && amt.chars().all(|c| c.is_ascii_digit()),
                "amount_fp8 must be a raw FP8 integer as a decimal string, got {amt:?}"
            );
        }
        assert_typed_sign_body(body, require_bundle)
    }

    fn assert_typed_sign_body(body: &JsonValue, require_bundle: bool) {
        assert!(
            body.get("hash").is_none(),
            "regression: a digest reached the enclave — the typed contract sends tx_blob only"
        );
        let blob = body["tx_blob"].as_str().unwrap_or("");
        assert!(
            !blob.is_empty() && blob.len() % 2 == 0 && blob.chars().all(|c| c.is_ascii_hexdigit()),
            "enclave received a malformed tx_blob: {blob}"
        );
        if require_bundle {
            assert!(
                body["quorum_bundle"]
                    .as_str()
                    .is_some_and(|b| !b.is_empty()),
                "governance signing must carry the β1 quorum bundle"
            );
        }
    }

    fn canned_signature() -> Json<JsonValue> {
        Json(serde_json::json!({
            "status": "success",
            "signature": {
                // Deterministic 32-byte r/s — the tests assert on the DER bytes.
                "r": "11".repeat(32),
                "s": "22".repeat(32),
            }
        }))
    }

    /// Spawns an axum mock enclave exposing the two typed signing routes,
    /// recording each hit and returning a canned signature envelope. Returns
    /// the base URL (no route suffix) and a hit-counter handle.
    async fn spawn_mock_enclave() -> (String, std::sync::Arc<AtomicUsize>) {
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let hits_value = hits.clone();
        let hits_gov = hits.clone();
        let app = Router::new()
            .route(
                "/v1/pool/sign/withdrawal-payment",
                post(move |Json(body): Json<JsonValue>| {
                    let hits = hits_value.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        assert_typed_sign_body_full(&body, false, true);
                        canned_signature()
                    }
                }),
            )
            .route(
                "/v1/pool/sign/governance-signerlistset",
                post(move |Json(body): Json<JsonValue>| {
                    let hits = hits_gov.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        assert_typed_sign_body(&body, true);
                        canned_signature()
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}/v1"), hits)
    }

    #[tokio::test]
    async fn wire_signerlist_passes_policy_and_yields_signature() {
        let (base_url, hits) = spawn_mock_enclave().await;
        let mut signer = test_local_signer();
        signer.enclave_url = base_url;

        let resp = P2PNode::handle_signing_request(
            &signer,
            Some(TEST_ESCROW),
            "wire-signerlist-1",
            &good_signerlist_tx(),
            &signer_acct_id_hex(),
            Some(TEST_BUNDLE_HEX),
            None,
        )
        .await;

        match resp {
            SigningMessage::Response {
                request_id,
                der_signature,
                compressed_pubkey,
                error,
                ..
            } => {
                assert_eq!(request_id, "wire-signerlist-1");
                assert!(error.is_none(), "expected no error, got: {error:?}");
                let der = der_signature.expect("signature must be present");
                let pk = compressed_pubkey.expect("pubkey must be present");
                // Production der_encode wraps r||s in DER. Length is
                // 70-72 bytes hex-encoded → 140-144 chars uppercase.
                assert!(
                    der.len() >= 140 && der.len() <= 144 && der == der.to_uppercase(),
                    "unexpected DER shape: {der}"
                );
                assert_eq!(pk, signer.compressed_pubkey.to_uppercase());
                assert_eq!(hits.load(Ordering::SeqCst), 1, "enclave hit exactly once");
            }
            _ => panic!("expected Response variant"),
        }
    }

    #[tokio::test]
    async fn wire_signerlist_with_quorum_one_rejected_before_enclave() {
        let (base_url, hits) = spawn_mock_enclave().await;
        let mut signer = test_local_signer();
        signer.enclave_url = base_url;

        let mut tx = good_signerlist_tx();
        tx["SignerQuorum"] = serde_json::json!(1);

        let resp = P2PNode::handle_signing_request(
            &signer,
            Some(TEST_ESCROW),
            "wire-signerlist-quorum1",
            &tx,
            &signer_acct_id_hex(),
            Some(TEST_BUNDLE_HEX),
            None,
        )
        .await;

        match resp {
            SigningMessage::Response {
                der_signature,
                error,
                ..
            } => {
                assert!(der_signature.is_none(), "policy must reject before signing");
                let e = error.expect("error message present");
                assert!(e.contains("policy: SignerQuorum 1 outside"), "got: {e}");
                assert_eq!(
                    hits.load(Ordering::SeqCst),
                    0,
                    "enclave MUST NOT be hit on policy reject"
                );
            }
            _ => panic!("expected Response variant"),
        }
    }

    #[tokio::test]
    async fn wire_signerlist_with_attacker_source_rejected_before_enclave() {
        let (base_url, hits) = spawn_mock_enclave().await;
        let mut signer = test_local_signer();
        signer.enclave_url = base_url;

        let mut tx = good_signerlist_tx();
        tx["Account"] = serde_json::json!(TEST_ATTACKER);

        let resp = P2PNode::handle_signing_request(
            &signer,
            Some(TEST_ESCROW),
            "wire-signerlist-attacker",
            &tx,
            &signer_acct_id_hex(),
            Some(TEST_BUNDLE_HEX),
            None,
        )
        .await;

        match resp {
            SigningMessage::Response {
                der_signature,
                error,
                ..
            } => {
                assert!(der_signature.is_none());
                let e = error.expect("error present");
                assert!(e.contains("does not match configured escrow"), "got: {e}");
                assert_eq!(hits.load(Ordering::SeqCst), 0);
            }
            _ => panic!("expected Response variant"),
        }
    }

    /// NO-BLIND CO-SIGN (audit High/Critical, 2026-09-25): a Payment request that
    /// carries no withdrawal claim must be refused HERE, before the enclave is touched.
    /// Exactly the shape of the SignerListSet-without-bundle test below, and for the
    /// same reason — each transaction type must arrive with what makes it checkable, and
    /// arriving without it is a rejection rather than a quiet fall back to signing blind.
    /// Asserts the enclave saw ZERO hits, so the refusal is genuinely local.
    #[tokio::test]
    async fn wire_payment_without_user_authorisation_rejected_before_enclave() {
        let (base_url, hits) = spawn_mock_enclave().await;
        let mut signer = test_local_signer();
        signer.enclave_url = base_url;
        let payment = serde_json::json!({
            "TransactionType": "Payment",
            "Account": TEST_ESCROW,
            "Destination": "rJGj4G5ekU9YS2HWzwXTVFQSWNewokACjm",
            "Amount": "1000000",
            "Fee": "60",
            "Sequence": 1,
            "SigningPubKey": ""
        });
        let resp = P2PNode::handle_signing_request(
            &signer,
            Some(TEST_ESCROW),
            "wire-payment-no-auth",
            &payment,
            &signer_acct_id_hex(),
            None,
            // a claim, but NO user authorisation — a host that strips it gets nothing signed
            Some(WithdrawalClaim {
                user_id: "rUser",
                amount_fp8: "100000000",
                auth: None,
            }),
        )
        .await;
        match resp {
            SigningMessage::Response {
                error,
                der_signature,
                ..
            } => {
                assert!(
                    der_signature.is_none(),
                    "a Payment without the user's authorisation must not be signed"
                );
                let msg = error.unwrap_or_default();
                assert!(
                    msg.contains("user authorisation"),
                    "rejection should name the missing authorisation, got: {msg}"
                );
            }
            other => panic!("expected a Response, got {other:?}"),
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "the enclave must not have been asked at all"
        );
    }

    /// A co-signer's refusal must reach the caller as its own text, not as "error decoding
    /// response body". The enclave server answers a refusal with a non-JSON prefix
    /// ("Error 409: Conflict\n{json}"); the already-handled one carries rc=-59, which the
    /// delivery loop recognises — and nothing else does.
    #[tokio::test]
    async fn a_cosign_refusal_surfaces_its_text_and_the_already_handled_code() {
        let app = Router::new().route(
            "/v1/pool/sign/withdrawal-payment",
            post(|| async {
                (
                    axum::http::StatusCode::CONFLICT,
                    "Error 409: Conflict\n{\"message\":\"Co-sign refused: this Sequence is already handled here (rc=-59)\",\"status\":\"error\"}",
                )
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let mut signer = test_local_signer();
        signer.enclave_url = format!("http://{addr}/v1");
        let auth = crate::withdraw_auth::WithdrawAuth {
            user_pubkey: format!("ED{}", "11".repeat(32)),
            user_sig: "22".repeat(64),
            auth_nonce: "1".into(),
            max_ledger: 4_000_000_000,
        };
        let payment = serde_json::json!({
            "TransactionType": "Payment",
            "Account": TEST_ESCROW,
            "Destination": "rJGj4G5ekU9YS2HWzwXTVFQSWNewokACjm",
            "Amount": "1000000",
            "Fee": "60",
            "Sequence": 1,
            "SigningPubKey": ""
        });
        let resp = P2PNode::handle_signing_request(
            &signer,
            Some(TEST_ESCROW),
            "wire-payment-already-handled",
            &payment,
            &signer_acct_id_hex(),
            None,
            Some(WithdrawalClaim {
                user_id: "rUser",
                amount_fp8: "100000000",
                auth: Some(&auth),
            }),
        )
        .await;
        match resp {
            SigningMessage::Response {
                error,
                der_signature,
                ..
            } => {
                assert!(der_signature.is_none());
                let msg = error.unwrap_or_default();
                assert!(msg.contains("HTTP 409"), "status must be named, got: {msg}");
                assert!(
                    !msg.contains("error decoding response body"),
                    "the refusal must not be masked as a parse error: {msg}"
                );
                assert!(
                    crate::withdrawal::is_already_handled_refusal(&msg),
                    "the already-handled code must survive to the caller: {msg}"
                );
            }
            other => panic!("expected a Response, got {other:?}"),
        }
    }

    #[test]
    fn signing_request_carries_the_authorisation_verbatim_on_the_wire() {
        let auth = crate::withdraw_auth::WithdrawAuth {
            user_pubkey: format!("ED{}", "11".repeat(32)),
            user_sig: "22".repeat(64),
            auth_nonce: "18446744073709551615".into(),
            max_ledger: 4_000_000_000,
        };
        let req = SigningMessage::Request {
            request_id: "a".into(),
            requester_peer_id: "p".into(),
            unsigned_tx: serde_json::json!({}),
            signer_account_id_hex: "00".into(),
            signer_xrpl_address: "r".into(),
            quorum_bundle: None,
            withdrawal_user_id: Some("rUser".into()),
            withdrawal_amount_fp8: Some("1".into()),
            withdrawal_auth: Some(auth.clone()),
        };
        let parsed: SigningMessage =
            serde_json::from_str(&serde_json::to_string(&req).unwrap()).unwrap();
        match parsed {
            SigningMessage::Request {
                withdrawal_auth, ..
            } => assert_eq!(
                withdrawal_auth,
                Some(auth),
                "u64 nonce and u32 ledger survive exactly"
            ),
            other => panic!("{other:?}"),
        }
        // an older peer's message (no field) still parses, as None
        let old = r#"{"type":"request","request_id":"a","requester_peer_id":"p","unsigned_tx":{},"signer_account_id_hex":"00","signer_xrpl_address":"r","quorum_bundle":null}"#;
        if let Ok(SigningMessage::Request {
            withdrawal_auth, ..
        }) = serde_json::from_str::<SigningMessage>(old)
        {
            assert!(withdrawal_auth.is_none());
        }
    }

    #[tokio::test]
    async fn wire_payment_without_withdrawal_claim_rejected_before_enclave() {
        let (base_url, hits) = spawn_mock_enclave().await;
        let mut signer = test_local_signer();
        signer.enclave_url = base_url;

        let payment = serde_json::json!({
            "TransactionType": "Payment",
            "Account": TEST_ESCROW,
            "Destination": "rJGj4G5ekU9YS2HWzwXTVFQSWNewokACjm",
            "Amount": "1000000",
            "Fee": "60",
            "Sequence": 1,
            "SigningPubKey": ""
        });

        let resp = P2PNode::handle_signing_request(
            &signer,
            Some(TEST_ESCROW),
            "wire-payment-no-claim",
            &payment,
            &signer_acct_id_hex(),
            None,
            None, // no withdrawal claim — the whole point of this test
        )
        .await;

        match resp {
            SigningMessage::Response {
                error,
                der_signature,
                ..
            } => {
                assert!(
                    der_signature.is_none(),
                    "a claimless Payment must not be signed"
                );
                let msg = error.unwrap_or_default();
                assert!(
                    msg.contains("withdrawal claim"),
                    "rejection should name the missing claim, got: {msg}"
                );
            }
            other => panic!("expected a Response, got {other:?}"),
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "the enclave must not have been asked at all"
        );
    }

    /// β4 Thread A (AC-β4-A1, RESP-β4-impl §5): a SignerListSet request WITHOUT
    /// the β1 quorum bundle must be refused here — before the enclave is touched
    /// — rather than failing opaquely inside it. Asserts the enclave saw zero
    /// hits, so the rejection is genuinely local.
    #[tokio::test]
    async fn wire_signerlist_without_bundle_rejected_before_enclave() {
        let (base_url, hits) = spawn_mock_enclave().await;
        let mut signer = test_local_signer();
        signer.enclave_url = base_url;

        let resp = P2PNode::handle_signing_request(
            &signer,
            Some(TEST_ESCROW),
            "wire-signerlist-no-bundle",
            &good_signerlist_tx(),
            &signer_acct_id_hex(),
            None, // governance request with no bundle
            None,
        )
        .await;

        match resp {
            SigningMessage::Response {
                der_signature,
                error,
                ..
            } => {
                assert!(der_signature.is_none(), "must not produce a signature");
                let err = error.expect("expected a rejection");
                assert!(
                    err.contains("quorum_bundle"),
                    "error should name the missing bundle, got: {err}"
                );
            }
            _ => panic!("expected Response"),
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "the enclave must not be contacted for a bundle-less SignerListSet"
        );
    }

    #[tokio::test]
    async fn signing_message_round_trips_signerlist_through_serde() {
        // Locks the wire contract: the `SigningMessage::Request`
        // serialization preserves a `SignerListSet` payload byte-equal
        // through one JSON round-trip. Without this, a future change
        // to SigningMessage's serde shape (e.g. adding a discriminator)
        // could silently break governance flow.
        let req = SigningMessage::Request {
            request_id: "rt-1".into(),
            requester_peer_id: "peer-A".into(),
            unsigned_tx: good_signerlist_tx(),
            signer_account_id_hex: signer_acct_id_hex(),
            signer_xrpl_address: test_local_signer().xrpl_address,
            quorum_bundle: Some(TEST_BUNDLE_HEX.to_string()),
            withdrawal_user_id: None,
            withdrawal_amount_fp8: None,
            withdrawal_auth: None,
        };
        let wire = serde_json::to_string(&req).expect("serialize");
        let parsed: SigningMessage = serde_json::from_str(&wire).expect("deserialize");
        match parsed {
            SigningMessage::Request {
                request_id,
                unsigned_tx,
                quorum_bundle,
                ..
            } => {
                assert_eq!(request_id, "rt-1");
                assert_eq!(unsigned_tx, good_signerlist_tx());
                // β4 Thread A: the β1 bundle must survive the wire — without it
                // the receiver's enclave refuses to cosign the SignerListSet.
                assert_eq!(quorum_bundle.as_deref(), Some(TEST_BUNDLE_HEX));
            }
            _ => panic!("expected Request"),
        }
    }

    // ── β1 membership-epoch transport ────────────────────────────

    #[test]
    fn decode_20_and_32_enforce_exact_length() {
        assert!(decode_20(&"ab".repeat(20)).is_some());
        assert!(decode_20(&"ab".repeat(19)).is_none()); // 19 bytes
        assert!(decode_20(&"ab".repeat(21)).is_none()); // 21 bytes
        assert!(decode_20("zz").is_none()); // not hex
        assert!(decode_32(&"cd".repeat(32)).is_some());
        assert!(decode_32(&"cd".repeat(31)).is_none());
    }

    /// β1 MembershipEpochRequest survives a serde round-trip with its full
    /// signer set intact — the wire shape every co-signer re-derives the
    /// message hash from. A drift in this shape silently breaks the
    /// membership-change flow, so it is pinned.
    #[test]
    fn membership_epoch_request_round_trips() {
        let req = SigningMessage::MembershipEpochRequest {
            request_id: "beta1-membership-xyz".into(),
            requester_peer_id: "peer-A".into(),
            escrow_hex: "aa".repeat(20),
            proposed_epoch: 5,
            prev_epoch_hash_hex: "bb".repeat(32),
            new_signers: vec![
                MembershipSignerWire {
                    account_id_hex: "01".repeat(20),
                    weight: 1,
                },
                MembershipSignerWire {
                    account_id_hex: "02".repeat(20),
                    weight: 2,
                },
            ],
            new_quorum: 2,
            op: 1,
            new_member_mrenclave_hex: "cc".repeat(32),
            descriptor_sigs_hex: "dd".repeat(64),
        };
        let wire = serde_json::to_string(&req).expect("serialize");
        // snake_case tag, per the enum's serde attr.
        assert!(wire.contains("\"type\":\"membership_epoch_request\""));
        let parsed: SigningMessage = serde_json::from_str(&wire).expect("deserialize");
        match parsed {
            SigningMessage::MembershipEpochRequest {
                request_id,
                proposed_epoch,
                new_signers,
                new_quorum,
                op,
                new_member_mrenclave_hex,
                descriptor_sigs_hex,
                ..
            } => {
                assert_eq!(request_id, "beta1-membership-xyz");
                assert_eq!(proposed_epoch, 5);
                assert_eq!(new_signers.len(), 2);
                assert_eq!(new_signers[1].weight, 2);
                assert_eq!(new_quorum, 2);
                // decision (b): the descriptor fields survive the wire round-trip.
                assert_eq!(op, 1);
                assert_eq!(new_member_mrenclave_hex, "cc".repeat(32));
                assert_eq!(descriptor_sigs_hex, "dd".repeat(64));
            }
            _ => panic!("expected MembershipEpochRequest"),
        }
    }

    /// β3.2b: the apply-broadcast wire contract (seal + confirm payloads) is the
    /// cross-node transport for the loopback-enclave apply, so it is pinned.
    #[test]
    fn membership_apply_seal_round_trips() {
        let msg = SigningMessage::MembershipApply {
            request_id: "beta-apply-xyz".into(),
            requester_peer_id: "peer-A".into(),
            payload: MembershipApplyPayload::Seal {
                escrow_hex: "aa".repeat(20),
                proposed_epoch: 7,
                prev_epoch_hash_hex: "bb".repeat(32),
                new_signers: vec![MembershipSignerWire {
                    account_id_hex: "01".repeat(20),
                    weight: 1,
                }],
                new_quorum: 1,
                quorum_bundle_hex: "deadbeef".into(),
                // REQ-β3.2c-impl (D-2): the outgoing (M-1) attesting set rides
                // the wire so every node retains the complete tuple.
                attesting_signers: vec![MembershipSignerWire {
                    account_id_hex: "02".repeat(20),
                    weight: 1,
                }],
                attesting_quorum: 1,
                desc_op: 1,
                desc_member_hex: "cc".repeat(32),
                descriptor_sigs_hex: "dd".repeat(64),
            },
        };
        let wire = serde_json::to_string(&msg).expect("serialize");
        assert!(wire.contains("\"type\":\"membership_apply\""));
        // payload is internally tagged by `op`.
        assert!(wire.contains("\"op\":\"seal\""));
        let parsed: SigningMessage = serde_json::from_str(&wire).expect("deserialize");
        match parsed {
            SigningMessage::MembershipApply {
                request_id,
                payload,
                ..
            } => {
                assert_eq!(request_id, "beta-apply-xyz");
                match payload {
                    MembershipApplyPayload::Seal {
                        proposed_epoch,
                        new_quorum,
                        quorum_bundle_hex,
                        attesting_signers,
                        attesting_quorum,
                        desc_op,
                        desc_member_hex,
                        descriptor_sigs_hex,
                        ..
                    } => {
                        // the governance descriptor of the transition round-trips too
                        assert_eq!(desc_op, 1);
                        assert_eq!(desc_member_hex, "cc".repeat(32));
                        assert_eq!(descriptor_sigs_hex, "dd".repeat(64));
                        assert_eq!(proposed_epoch, 7);
                        assert_eq!(new_quorum, 1);
                        assert_eq!(quorum_bundle_hex, "deadbeef");
                        // D-2: the attesting (M-1) set round-trips on the wire.
                        assert_eq!(attesting_signers.len(), 1);
                        assert_eq!(attesting_signers[0].account_id_hex, "02".repeat(20));
                        assert_eq!(attesting_quorum, 1);
                    }
                    _ => panic!("expected Seal payload"),
                }
            }
            _ => panic!("expected MembershipApply"),
        }
    }

    #[test]
    fn membership_signers_pack_unpack_round_trips() {
        let signers = vec![
            MembershipSignerWire {
                account_id_hex: "01".repeat(20),
                weight: 1,
            },
            MembershipSignerWire {
                account_id_hex: "ab".repeat(20),
                weight: 7,
            },
        ];
        let packed = pack_membership_signers(&signers);
        // count * 24 bytes, hex → count * 48 hex chars.
        assert_eq!(packed.len(), 2 * 24 * 2);
        let back = unpack_membership_signers(&packed);
        assert_eq!(back.len(), 2);
        assert_eq!(back[0].account_id_hex, "01".repeat(20));
        assert_eq!(back[0].weight, 1);
        assert_eq!(back[1].account_id_hex, "ab".repeat(20));
        assert_eq!(back[1].weight, 7);
        // empty round-trips to empty; malformed unpacks to empty (never panics).
        assert!(pack_membership_signers(&[]).is_empty());
        assert!(unpack_membership_signers("").is_empty());
        assert!(unpack_membership_signers("zz").is_empty());
    }

    #[test]
    fn membership_apply_confirm_round_trips() {
        let msg = SigningMessage::MembershipApply {
            request_id: "beta-apply-conf".into(),
            requester_peer_id: "peer-B".into(),
            payload: MembershipApplyPayload::Confirm {
                escrow_hex: "aa".repeat(20),
                signed_xrpl_tx_blob_hex: "1234".into(),
                tx_hash_hex: "ee".repeat(32),
                ledger_index: 9_001,
            },
        };
        let wire = serde_json::to_string(&msg).expect("serialize");
        assert!(wire.contains("\"op\":\"confirm\""));
        let parsed: SigningMessage = serde_json::from_str(&wire).expect("deserialize");
        match parsed {
            SigningMessage::MembershipApply { payload, .. } => match payload {
                MembershipApplyPayload::Confirm {
                    tx_hash_hex,
                    ledger_index,
                    ..
                } => {
                    assert_eq!(tx_hash_hex, "ee".repeat(32));
                    assert_eq!(ledger_index, 9_001);
                }
                _ => panic!("expected Confirm payload"),
            },
            _ => panic!("expected MembershipApply"),
        }
    }

    #[test]
    fn a_unl_policy_request_without_the_domain_flag_is_the_node_domain() {
        // a peer on the previous build sends no `log_domain`: it must still parse, as the node domain
        let old = r#"{"type":"unl_policy_request","request_id":"unl-policy-1",
            "requester_peer_id":"p","proposed_epoch":2,"prev_unl_hash_hex":"00",
            "pinned_ledger_seq":5,"quorum_num":5,"quorum_den":6}"#;
        match serde_json::from_str::<SigningMessage>(old).unwrap() {
            SigningMessage::UnlPolicyRequest { log_domain, .. } => assert!(!log_domain),
            m => panic!("{m:?}"),
        }
        let new = old.replace(
            "\"proposed_epoch\"",
            "\"log_domain\":true,\"proposed_epoch\"",
        );
        match serde_json::from_str::<SigningMessage>(&new).unwrap() {
            SigningMessage::UnlPolicyRequest { log_domain, .. } => assert!(log_domain),
            m => panic!("{m:?}"),
        }
    }

    /// REGRESSION (β4-B genesis, 2026-08-02): the enclave typed-sign routes decode
    /// `session_key` with `from_hex`, which expects NO `0x` prefix. Config /
    /// node-bootstrap op-JSON store it 0x-prefixed. `session_key_hex()` MUST strip
    /// the prefix — otherwise the server rejects every membership consent with
    /// "refused (malformed set or invalid input)" (the key mis-lengths past 32
    /// bytes and fails `typed_sign_preamble` before the ecall), the collector
    /// gathers 0 consents, and the whole β membership / genesis flow stalls.
    #[test]
    fn session_key_hex_strips_0x_prefix() {
        let signer = LocalSigner {
            enclave_url: "https://localhost:9088/v1".into(),
            address: "0x85f9".into(),
            session_key: "0x5bb00f4c".into(),
            compressed_pubkey: String::new(),
            xrpl_address: String::new(),
        };
        assert_eq!(signer.session_key_hex(), "5bb00f4c");
        // Idempotent when already bare (no double-strip, no panic).
        let bare = LocalSigner {
            session_key: "deadbeef".into(),
            ..signer
        };
        assert_eq!(bare.session_key_hex(), "deadbeef");
    }

    /// GEN-3-R1: the single normalization function — the class fix that both the
    /// boundary (`set_local_signer`, which stores the result so a later direct
    /// `.session_key` read is also bare) and the accessor (`session_key_hex`) call.
    #[test]
    fn canonical_session_key_normalizes_and_is_idempotent() {
        assert_eq!(canonical_session_key("0x5bb00f4c"), "5bb00f4c"); // strip
        assert_eq!(canonical_session_key("5bb00f4c"), "5bb00f4c"); // already bare
        assert_eq!(canonical_session_key(""), ""); // empty, no panic
    }

    // ── cluster isolation (topics + identify namespaced by escrow) ──────────────────────────

    const NS_LIVE: &str = "rfYnJDSAeFuDCUTq2oYbckbJcz3gAJTNCd";
    const NS_OTHER: &str = "rEHEARSALescrowXXXXXXXXXXXXXXXXXXX";

    #[test]
    fn cluster_topics_are_disjoint_across_clusters_on_every_topic() {
        let live: HashSet<String> = ALL_TOPIC_SUFFIXES
            .iter()
            .map(|t| cluster_topic(NS_LIVE, t))
            .collect();
        let other: HashSet<String> = ALL_TOPIC_SUFFIXES
            .iter()
            .map(|t| cluster_topic(NS_OTHER, t))
            .collect();
        assert_eq!(
            live.len(),
            ALL_TOPIC_SUFFIXES.len(),
            "topic names collide within a cluster"
        );
        assert!(
            live.is_disjoint(&other),
            "two clusters share a topic: {:?}",
            live.intersection(&other).collect::<Vec<_>>()
        );
        // and no namespaced topic equals a pre-namespace (global) one
        for t in ALL_TOPIC_SUFFIXES {
            assert!(!live.contains(&format!("perp-dex/{t}")));
        }
        assert_eq!(
            cluster_topic(NS_LIVE, ORDERS_TOPIC),
            format!("perp-dex/{NS_LIVE}/orders")
        );
    }

    #[test]
    fn identify_namespace_is_exact_match_only() {
        let ours = cluster_identify_protocol(NS_LIVE);
        assert!(peer_in_cluster(&ours, &cluster_identify_protocol(NS_LIVE)));
        assert!(!peer_in_cluster(
            &ours,
            &cluster_identify_protocol(NS_OTHER)
        ));
        assert!(
            !peer_in_cluster(&ours, "/perp-dex/0.1.0"),
            "a pre-namespace build must be refused"
        );
        assert!(!peer_in_cluster(&ours, &format!("{ours}x")));
        assert!(!peer_in_cluster(&ours, ""));
    }

    #[test]
    fn cluster_namespace_rejects_structure_characters() {
        assert!(validate_cluster_ns(NS_LIVE).is_ok());
        for bad in ["", "a/b", "a b", "../x", "r\u{0430}bc"] {
            assert!(validate_cluster_ns(bad).is_err(), "accepted {bad:?}");
        }
    }

    /// Layer 1 on its own (independent of the identify reject, which would mask it in the
    /// two-node test): the node subscribes to EXACTLY the namespaced topics, every one of them.
    #[tokio::test]
    async fn node_subscribes_only_to_its_namespaced_topics() {
        let (batch_tx, _b) = mpsc::channel(1);
        let (el_tx, _e) = mpsc::channel(1);
        let node = P2PNode::new(
            &format!("/ip4/127.0.0.1/tcp/{}", free_tcp_port()),
            NS_LIVE,
            Keypair::generate_ed25519(),
            batch_tx,
            el_tx,
            Arc::new(std::sync::atomic::AtomicU32::new(0)),
        )
        .await
        .unwrap();
        let subscribed: HashSet<gossipsub::TopicHash> =
            node.swarm.behaviour().gossipsub.topics().cloned().collect();
        let expected: HashSet<gossipsub::TopicHash> = ALL_TOPIC_SUFFIXES
            .iter()
            .map(|t| gossipsub::IdentTopic::new(cluster_topic(NS_LIVE, t)).hash())
            .collect();
        assert_eq!(subscribed, expected);
    }

    #[tokio::test]
    async fn node_refuses_to_start_without_a_valid_namespace() {
        let (batch_tx, _b) = mpsc::channel(1);
        let (el_tx, _e) = mpsc::channel(1);
        let r = P2PNode::new(
            &format!("/ip4/127.0.0.1/tcp/{}", free_tcp_port()),
            "",
            Keypair::generate_ed25519(),
            batch_tx,
            el_tx,
            Arc::new(std::sync::atomic::AtomicU32::new(0)),
        )
        .await;
        assert!(r.is_err());
    }

    fn free_tcp_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    struct TestNode {
        election_out: mpsc::Sender<ElectionMessage>,
        election_in: mpsc::Receiver<ElectionMessage>,
        peers: Arc<std::sync::atomic::AtomicU32>,
        addr: String,
        peer_id: String,
        task: tokio::task::JoinHandle<()>,
    }

    async fn spawn_test_node(ns: &str, dial: Option<&str>) -> TestNode {
        spawn_test_node_with(ns, dial, None).await
    }

    async fn spawn_test_node_with(
        ns: &str,
        dial: Option<&str>,
        members: Option<Vec<PeerId>>,
    ) -> TestNode {
        let port = free_tcp_port();
        let addr = format!("/ip4/127.0.0.1/tcp/{port}");
        let (batch_tx, _batch_rx) = mpsc::channel(16);
        let (election_in_tx, election_in) = mpsc::channel(64);
        let peers = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let mut node = P2PNode::new(
            &addr,
            ns,
            Keypair::generate_ed25519(),
            batch_tx,
            election_in_tx,
            peers.clone(),
        )
        .await
        .expect("node starts");
        let (election_out, election_out_rx) = mpsc::channel(64);
        node.set_election_publish_channel(election_out_rx);
        if let Some(m) = members {
            node.set_member_peers(m);
        }
        if let Some(d) = dial {
            node.dial(d).expect("dial");
        }
        let peer_id = node.peer_id.to_string();
        // keep _batch_rx alive for the node's lifetime by moving it into the task
        let task = tokio::spawn(async move {
            let _keep = _batch_rx;
            node.run().await;
        });
        TestNode {
            election_out,
            election_in,
            peers,
            addr,
            peer_id,
            task,
        }
    }

    /// A start-time dial that fires before the peer listens is retried: the peer comes up a second later,
    /// never dials back, and the two still connect (E2E 10d-1d, 2026-12-06: three orchestrators started in
    /// the same millisecond, one was left unconnected for good and every rejoin round fell short).
    #[tokio::test]
    async fn a_dial_before_the_peer_listens_is_retried() {
        let kp = Keypair::generate_ed25519();
        let later_id = PeerId::from(kp.public());
        let later_addr = format!("/ip4/127.0.0.1/tcp/{}", free_tcp_port());
        let early = spawn_test_node(
            "rRedialTestNamespace1",
            Some(&format!("{later_addr}/p2p/{later_id}")),
        )
        .await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(
            early.peers.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "nothing listens yet"
        );
        let (batch_tx, _batch_rx) = mpsc::channel(16);
        let (election_in_tx, _election_in) = mpsc::channel(64);
        let peers = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let mut later = P2PNode::new(
            &later_addr,
            "rRedialTestNamespace1",
            kp,
            batch_tx,
            election_in_tx,
            peers.clone(),
        )
        .await
        .expect("node starts");
        let t = tokio::spawn(async move { later.run().await });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        while early.peers.load(std::sync::atomic::Ordering::SeqCst) == 0
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            early.peers.load(std::sync::atomic::Ordering::SeqCst) >= 1,
            "the early node redials its start-time peer once it listens"
        );
        t.abort();
        early.task.abort();
    }

    /// Publish heartbeats from `a` for `secs`, return whether `b` received any.
    async fn b_hears_a(a: &TestNode, b: &mut TestNode, secs: u64) -> bool {
        let me = a.peer_id.clone();
        b_hears_a_as(a, b, secs, &me).await
    }

    static HB_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

    /// Same, with the heartbeat naming `declared` as its sender.
    async fn b_hears_a_as(a: &TestNode, b: &mut TestNode, secs: u64, declared: &str) -> bool {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
        while tokio::time::Instant::now() < deadline {
            let _ = a
                .election_out
                .send(ElectionMessage::Heartbeat {
                    peer_id: declared.to_string(),
                    priority: 1,
                    // Unique per send: gossipsub refuses to republish an identical message, so a fixed
                    // value would make every heartbeat after the first silently go nowhere.
                    seq_num: HB_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
                })
                .await;
            if let Ok(Some(_)) =
                tokio::time::timeout(Duration::from_millis(300), b.election_in.recv()).await
            {
                return true;
            }
        }
        false
    }

    /// Positive control: two nodes of the SAME cluster connect and exchange gossip.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn same_cluster_nodes_exchange_gossip() {
        let a = spawn_test_node(NS_LIVE, None).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut b = spawn_test_node(NS_LIVE, Some(&a.addr)).await;
        assert!(
            b_hears_a(&a, &mut b, 15).await,
            "same-cluster gossip did not flow"
        );
        assert!(b.peers.load(std::sync::atomic::Ordering::Relaxed) >= 1);
        a.task.abort();
        b.task.abort();
    }

    /// Election origin binding on a real swarm: a heartbeat whose declared sender is not its signed
    /// author never reaches the election state machine, while the honest one from the same node does.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_election_message_naming_another_peer_is_dropped_on_the_wire() {
        let a = spawn_test_node(NS_LIVE, None).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut b = spawn_test_node(NS_LIVE, Some(&a.addr)).await;
        assert!(
            b_hears_a(&a, &mut b, 15).await,
            "control: honest heartbeats flow"
        );
        let victim = b.peer_id.clone();
        assert!(
            !b_hears_a_as(&a, &mut b, 6, &victim).await,
            "a heartbeat claiming to be another peer was delivered"
        );
        a.task.abort();
        b.task.abort();
    }

    /// The member allowlist on a real swarm: a node that does not list the sender as a member drops its
    /// election messages; listing it lets them through.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn election_messages_from_a_non_member_are_dropped_on_the_wire() {
        let a = spawn_test_node(NS_LIVE, None).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let a_id: PeerId = a.peer_id.parse().unwrap();
        let mut member = spawn_test_node_with(NS_LIVE, Some(&a.addr), Some(vec![a_id])).await;
        assert!(
            b_hears_a(&a, &mut member, 15).await,
            "control: a listed member is heard"
        );
        let mut stranger =
            spawn_test_node_with(NS_LIVE, Some(&a.addr), Some(vec![PeerId::random()])).await;
        assert!(
            !b_hears_a(&a, &mut stranger, 8).await,
            "a non-member's election message was delivered"
        );
        a.task.abort();
        member.task.abort();
        stranger.task.abort();
    }

    struct LogTestNode {
        node: TestNode,
        inbound: mpsc::Receiver<crate::log_transport::LogInbound>,
        outbound: mpsc::Sender<crate::log_transport::LogOutbound>,
        /// 10d-1c: election messages, routed past the log loop
        elect: mpsc::Receiver<(PeerId, crate::log_election::Msg)>,
        health: Arc<crate::log_node::LogHealth>,
    }

    async fn spawn_log_node(
        dial: &[&str],
        members: Vec<PeerId>,
        keypair: Keypair,
        dir: &std::path::Path,
    ) -> LogTestNode {
        let (batch_tx, _batch_rx) = mpsc::channel(64);
        let (election_in_tx, election_in) = mpsc::channel(64);
        let peers = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let addr = format!("/ip4/127.0.0.1/tcp/{}", free_tcp_port());
        let mut node = P2PNode::new(
            &addr,
            NS_LIVE,
            keypair,
            batch_tx,
            election_in_tx,
            peers.clone(),
        )
        .await
        .expect("node starts");
        let (in_tx, inbound) = mpsc::channel(64);
        let (outbound, out_rx) = mpsc::channel(64);
        node.set_member_peers(members);
        node.enable_log_transport(dir.to_path_buf(), in_tx, out_rx)
            .expect("log transport on");
        let (el_tx, elect) = mpsc::channel(64);
        node.enable_election(el_tx).expect("election on");
        let health = Arc::new(crate::log_node::LogHealth::new("follow"));
        node.report_drops_to(health.clone());
        // Head reports: this node's "enclave" answers with the challenge's first byte repeated, so a
        // test can tell the answer was made over the requester's challenge.
        let (ask_tx, mut ask_rx) = mpsc::channel::<crate::log_transport::HeadReportAsk>(8);
        node.enable_head_reports(ask_tx).expect("head reports on");
        tokio::spawn(async move {
            while let Some(a) = ask_rx.recv().await {
                let _ = a.reply.send(Some(vec![
                    a.challenge[0];
                    crate::log_transport::HEAD_REPORT_LEN_V3
                ]));
            }
        });
        // NACKs: this node's "enclave" NACKs a batch whose first byte is even (the NACK carries that
        // byte) and refuses an odd one with -244.
        let (nack_tx, mut nack_rx) = mpsc::channel::<crate::log_transport::NackAsk>(4);
        node.enable_nack_serve(nack_tx).expect("NACKs on");
        tokio::spawn(async move {
            while let Some(a) = nack_rx.recv().await {
                let b = a.req.batch[0];
                let _ = a.reply.send(if b % 2 == 0 {
                    crate::log_transport::NackResponse::Nack(vec![b; crate::log_client::NACK_LEN])
                } else {
                    crate::log_transport::NackResponse::Refused(-244)
                });
            }
        });
        let (election_out, election_out_rx) = mpsc::channel(64);
        node.set_election_publish_channel(election_out_rx);
        for d in dial {
            node.dial(d).expect("dial");
        }
        let peer_id = node.peer_id.to_string();
        let task = tokio::spawn(async move {
            let _keep = _batch_rx;
            node.run().await;
        });
        LogTestNode {
            node: TestNode {
                election_out,
                election_in,
                peers,
                addr,
                peer_id,
                task,
            },
            inbound,
            outbound,
            elect,
            health,
        }
    }

    /// 10d-1c beat independence: a log loop that stopped draining its queue (a long re-sync, a slow
    /// apply) must not delay election messages. B's log queue is never read; A floods it with
    /// announcements far past its capacity, then sends beats, which B's election channel must receive.
    /// If the transport awaited the log queue, B's swarm would stall at the 65th message and no beat
    /// would arrive.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stalled_log_loop_does_not_delay_election_messages() {
        let (ka, kb) = (Keypair::generate_ed25519(), Keypair::generate_ed25519());
        let (ia, ib) = (ka.public().to_peer_id(), kb.public().to_peer_id());
        let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let a = spawn_log_node(&[], vec![ia, ib], ka, da.path()).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut b = spawn_log_node(&[&a.node.addr], vec![ia, ib], kb, db.path()).await;
        // mesh formation: A beats until B's election channel hears one (the log queue is untouched)
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let mut n = 0u64;
        loop {
            assert!(tokio::time::Instant::now() < deadline, "mesh never formed");
            n += 1;
            let beat = crate::log_election::Msg::Beat { term: 1 };
            a.outbound
                .send(crate::log_transport::LogOutbound::Publish(
                    crate::log_transport::Outgoing::election(&beat, n),
                ))
                .await
                .unwrap();
            if let Ok(Some(_)) =
                tokio::time::timeout(Duration::from_millis(300), b.elect.recv()).await
            {
                break;
            }
        }
        while b.elect.try_recv().is_ok() {}
        // flood B's log queue (capacity 64) well past full; nobody reads it
        for k in 0..300u64 {
            let g = crate::log_wire::announce_for(10 + k, &[6; 32], b"x").unwrap();
            a.outbound
                .send(crate::log_transport::LogOutbound::Publish(
                    crate::log_transport::Outgoing::unchecked(g),
                ))
                .await
                .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        let mut got = None;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while got.is_none() && tokio::time::Instant::now() < deadline {
            n += 1;
            let beat = crate::log_election::Msg::Beat { term: 7 };
            a.outbound
                .send(crate::log_transport::LogOutbound::Publish(
                    crate::log_transport::Outgoing::election(&beat, n),
                ))
                .await
                .unwrap();
            if let Ok(Some((from, m))) =
                tokio::time::timeout(Duration::from_millis(300), b.elect.recv()).await
            {
                if m == (crate::log_election::Msg::Beat { term: 7 }) {
                    got = Some(from);
                }
            }
        }
        assert_eq!(
            got,
            Some(ia),
            "a beat after the flood never reached the election"
        );
        // control: the log queue did fill (the flood reached B), so the beat really went past it
        let mut queued = 0;
        while b.inbound.try_recv().is_ok() {
            queued += 1;
        }
        assert_eq!(queued, 64, "the flood must have filled B's log queue");
        // the drops are counted in B's status, per queue (the election queue was drained: no drop)
        let d = b.health.snapshot().queue_drops;
        assert!(d.log > 0, "dropped log messages must be counted: {d:?}");
        assert_eq!(d.election, 0, "{d:?}");
        a.node.task.abort();
        b.node.task.abort();
    }

    async fn fetch(
        n: &LogTestNode,
        seq: u64,
        peer: PeerId,
    ) -> anyhow::Result<crate::log_transport::FetchResponse> {
        let (reply, rx) = tokio::sync::oneshot::channel();
        n.outbound
            .send(crate::log_transport::LogOutbound::Fetch {
                kind: crate::log_wire::FetchKind::Record,
                seq,
                peer,
                reply,
            })
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(20), rx)
            .await
            .expect("fetch answered")
            .unwrap()
    }

    async fn head_report(
        n: &LogTestNode,
        challenge: u8,
        peer: PeerId,
    ) -> anyhow::Result<crate::log_transport::HeadReportResponse> {
        let (reply, rx) = tokio::sync::oneshot::channel();
        n.outbound
            .send(crate::log_transport::LogOutbound::HeadReport {
                challenge: [challenge; 32],
                peer,
                reply,
            })
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(20), rx)
            .await
            .expect("head report answered")
            .unwrap()
    }

    async fn nack_req(
        n: &LogTestNode,
        first: u8,
        peer: PeerId,
    ) -> anyhow::Result<crate::log_transport::NackResponse> {
        let (reply, rx) = tokio::sync::oneshot::channel();
        n.outbound
            .send(crate::log_transport::LogOutbound::Nack {
                req: crate::log_transport::NackRequest {
                    batch: vec![first; 200],
                    sig_bundle: vec![1; 67],
                },
                peer,
                reply,
            })
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(20), rx)
            .await
            .expect("NACK request answered")
            .unwrap()
    }

    /// NACKs on real swarms: a member's request reaches the peer's enclave task and its answer (a NACK
    /// or a refusal code) comes back; a node the peer does not list gets nothing, and a node does not
    /// ask a peer it does not list.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn nacks_are_served_to_members_only() {
        let (ka, kb, kc) = (
            Keypair::generate_ed25519(),
            Keypair::generate_ed25519(),
            Keypair::generate_ed25519(),
        );
        let (ia, ib, ic) = (
            ka.public().to_peer_id(),
            kb.public().to_peer_id(),
            kc.public().to_peer_id(),
        );
        let (da, db, dc) = (
            tempfile::tempdir().unwrap(),
            tempfile::tempdir().unwrap(),
            tempfile::tempdir().unwrap(),
        );
        let a = spawn_log_node(&[], vec![ia, ib], ka, da.path()).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let b = spawn_log_node(&[&a.node.addr], vec![ia, ib], kb, db.path()).await;
        let c = spawn_log_node(
            &[&a.node.addr, &b.node.addr],
            vec![ia, ib, ic],
            kc,
            dc.path(),
        )
        .await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let got = loop {
            assert!(
                tokio::time::Instant::now() < deadline,
                "B never got A's NACK"
            );
            if let Ok(r) = nack_req(&b, 0x42, ia).await {
                break r;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        assert_eq!(
            got,
            crate::log_transport::NackResponse::Nack(vec![0x42; crate::log_client::NACK_LEN])
        );
        assert_eq!(
            nack_req(&b, 0x43, ia).await.unwrap(),
            crate::log_transport::NackResponse::Refused(-244),
            "the refusal code comes back"
        );
        assert!(
            nack_req(&c, 0x44, ia).await.is_err(),
            "A does not answer a non-member"
        );
        assert!(
            nack_req(&b, 0x46, ic).await.is_err(),
            "B does not ask a non-member"
        );
        a.node.task.abort();
        b.node.task.abort();
        c.node.task.abort();
    }

    /// D11.3 on real swarms: a member gets the peer's report over ITS challenge; a node the peer does not
    /// list gets nothing, and a node does not ask a peer it does not list.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn head_reports_are_served_to_members_only() {
        let (ka, kb, kc) = (
            Keypair::generate_ed25519(),
            Keypair::generate_ed25519(),
            Keypair::generate_ed25519(),
        );
        let (ia, ib, ic) = (
            ka.public().to_peer_id(),
            kb.public().to_peer_id(),
            kc.public().to_peer_id(),
        );
        let (da, db, dc) = (
            tempfile::tempdir().unwrap(),
            tempfile::tempdir().unwrap(),
            tempfile::tempdir().unwrap(),
        );
        let a = spawn_log_node(&[], vec![ia, ib], ka, da.path()).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let b = spawn_log_node(&[&a.node.addr], vec![ia, ib], kb, db.path()).await;
        let c = spawn_log_node(
            &[&a.node.addr, &b.node.addr],
            vec![ia, ib, ic],
            kc,
            dc.path(),
        )
        .await;
        // B asks A until the connection is up (the first attempts may race the dial).
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let got = loop {
            assert!(
                tokio::time::Instant::now() < deadline,
                "B never got A's report"
            );
            if let Ok(r) = head_report(&b, 0x42, ia).await {
                break r;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        assert_eq!(
            got,
            Some(vec![0x42; crate::log_transport::HEAD_REPORT_LEN_V3]),
            "over B's own challenge"
        );
        assert!(
            head_report(&c, 0x43, ia).await.is_err(),
            "A does not answer a non-member"
        );
        assert!(
            head_report(&b, 0x44, ic).await.is_err(),
            "B does not ask a non-member"
        );
        a.node.task.abort();
        b.node.task.abort();
        c.node.task.abort();
    }

    fn test_record(seq: u64) -> crate::log_store::LogRecord {
        crate::log_store::LogRecord {
            seq,
            chain_hash: [5; 32],
            market_id: 0,
            batch: vec![1; 100],
            quote_blob: vec![2; 50],
            // Larger than one gossip message may be: only the fetch path can carry it.
            side_blobs: vec![3; 100 * 1024],
            sig_bundle: vec![4; 70],
        }
    }

    #[test]
    fn the_log_transport_is_refused_without_member_peers() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let (batch_tx, _b) = mpsc::channel(1);
            let (e_tx, _e) = mpsc::channel(1);
            let addr = format!("/ip4/127.0.0.1/tcp/{}", free_tcp_port());
            let mut node = P2PNode::new(
                &addr,
                NS_LIVE,
                Keypair::generate_ed25519(),
                batch_tx,
                e_tx,
                Arc::new(std::sync::atomic::AtomicU32::new(0)),
            )
            .await
            .unwrap();
            let d = tempfile::tempdir().unwrap();
            let (i, _ir) = mpsc::channel(1);
            let (_o, or) = mpsc::channel(1);
            assert!(
                node.enable_log_transport(d.path().to_path_buf(), i, or)
                    .is_err(),
                "no member set"
            );
            node.set_member_peers(Vec::new());
            let (i, _ir) = mpsc::channel(1);
            let (_o, or) = mpsc::channel(1);
            assert!(
                node.enable_log_transport(d.path().to_path_buf(), i, or)
                    .is_err(),
                "empty member set"
            );
        });
    }

    /// End to end on real swarms: A stores a record larger than any gossip message, announces it; B
    /// receives the header, fetches the body from A, and it verifies against the header. A node A does
    /// not list as a member gets nothing — neither the record nor its fetch answered.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_member_fetches_an_announced_record_and_a_stranger_does_not() {
        let (ka, kb, kc) = (
            Keypair::generate_ed25519(),
            Keypair::generate_ed25519(),
            Keypair::generate_ed25519(),
        );
        let (ia, ib, ic) = (
            ka.public().to_peer_id(),
            kb.public().to_peer_id(),
            kc.public().to_peer_id(),
        );
        let (da, db, dc) = (
            tempfile::tempdir().unwrap(),
            tempfile::tempdir().unwrap(),
            tempfile::tempdir().unwrap(),
        );
        let mut store = crate::log_store::LogStore::open(da.path()).unwrap();
        let rec = test_record(1);
        let durable = store.put(&rec).unwrap();
        // C holds the same record, so a refusal to fetch from C can only be B's own member rule.
        crate::log_store::LogStore::open(dc.path())
            .unwrap()
            .put(&rec)
            .unwrap();
        let file = std::fs::read(da.path().join(format!("{:020}.rec", 1))).unwrap();
        assert!(
            file.len() > 65536,
            "the record must exceed the gossip limit for this test to mean anything"
        );

        let a = spawn_log_node(&[], vec![ia, ib], ka, da.path()).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut b = spawn_log_node(&[&a.node.addr], vec![ia, ib], kb, db.path()).await;
        // C lists A and B (so it may ask A, and would serve B), but neither A nor B lists C. C is
        // connected to both, so every refusal below is a member rule, not a missing connection.
        let c = spawn_log_node(
            &[&a.node.addr, &b.node.addr],
            vec![ia, ib, ic],
            kc,
            dc.path(),
        )
        .await;

        // A announces until B hears it (mesh formation takes a moment).
        let announce = crate::log_transport::Outgoing::announce(&durable);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let heard = loop {
            assert!(
                tokio::time::Instant::now() < deadline,
                "B never heard the announcement"
            );
            a.outbound
                .send(crate::log_transport::LogOutbound::Publish(announce.clone()))
                .await
                .unwrap();
            if let Ok(Some(m)) =
                tokio::time::timeout(Duration::from_millis(500), b.inbound.recv()).await
            {
                break m;
            }
        };
        assert_eq!(heard.author, ia);
        let crate::log_wire::Parsed::Announce(ann) = heard.msg else {
            panic!("not an announcement")
        };

        let body = fetch(&b, 1, ia).await.unwrap().expect("A has record 1");
        assert_eq!(crate::log_wire::verify_fetched(&ann, &body).unwrap(), rec);
        assert_eq!(
            fetch(&b, 2, ia).await.unwrap(),
            None,
            "A does not have record 2"
        );
        assert!(
            fetch(&b, 1, ic).await.is_err(),
            "B does not fetch from a non-member"
        );
        assert!(
            fetch(&c, 1, ia).await.is_err(),
            "A does not serve a non-member"
        );

        // D is a stranger connected to A only, so its announcement reaches B only relayed by A (a
        // member): B must still drop it, because its signed author is not a member. (C is connected to
        // B directly, so C cannot test this.) A's announcements are the control that the relay path
        // works at all.
        let kd = Keypair::generate_ed25519();
        let id_ = kd.public().to_peer_id();
        let dd = tempfile::tempdir().unwrap();
        let d = spawn_log_node(&[&a.node.addr], vec![ia, id_], kd, dd.path()).await;
        // Every publish has a fresh seq: gossipsub refuses to republish identical bytes,
        // so a repeated message would be one attempt, not many.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let mut saw_control = false;
        let mut n = 0u64;
        while tokio::time::Instant::now() < deadline && !saw_control {
            n += 1;
            let from_c = crate::log_wire::announce_for(1_000 + n, &[6; 32], &file).unwrap();
            let control = crate::log_wire::announce_for(2_000 + n, &[6; 32], &file).unwrap();
            for (node, g) in [(&d, from_c), (&a, control)] {
                node.outbound
                    .send(crate::log_transport::LogOutbound::Publish(
                        crate::log_transport::Outgoing::unchecked(g),
                    ))
                    .await
                    .unwrap();
            }
            while let Ok(Some(m)) =
                tokio::time::timeout(Duration::from_millis(300), b.inbound.recv()).await
            {
                assert_ne!(m.author, id_, "a non-member's announcement was delivered");
                if matches!(m.msg, crate::log_wire::Parsed::Announce(x) if x.seq > 2_000) {
                    saw_control = true;
                }
            }
        }
        // Keep D publishing a little longer after the control arrived: a delivered D message would
        // land in this window too.
        for k in 0..10u64 {
            let g = crate::log_wire::announce_for(5_000 + k, &[6; 32], &file).unwrap();
            d.outbound
                .send(crate::log_transport::LogOutbound::Publish(
                    crate::log_transport::Outgoing::unchecked(g),
                ))
                .await
                .unwrap();
            while let Ok(Some(m)) =
                tokio::time::timeout(Duration::from_millis(200), b.inbound.recv()).await
            {
                assert_ne!(m.author, id_, "a non-member's announcement was delivered");
            }
        }
        assert!(saw_control, "control: a member's announcement still flows");

        a.node.task.abort();
        b.node.task.abort();
        c.node.task.abort();
        d.node.task.abort();
    }

    /// The isolation property: a node of ANOTHER cluster that dials in (a mis-peered rehearsal)
    /// receives nothing, and the identify check drops the connection on both sides.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn other_cluster_node_is_refused_and_hears_nothing() {
        let a = spawn_test_node(NS_LIVE, None).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut b = spawn_test_node(NS_OTHER, Some(&a.addr)).await;
        assert!(
            !b_hears_a(&a, &mut b, 8).await,
            "gossip crossed between clusters"
        );
        // identify-reject closed the connection: both sides back to zero peers
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let pa = a.peers.load(std::sync::atomic::Ordering::Relaxed);
            let pb = b.peers.load(std::sync::atomic::Ordering::Relaxed);
            if pa == 0 && pb == 0 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "cross-cluster connection not closed (a={pa}, b={pb})"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        a.task.abort();
        b.task.abort();
    }

    // ── operator approval of peers' delegation / governance / repro requests ──

    async fn bare_node(kp: Keypair) -> P2PNode {
        let (batch_tx, _b) = mpsc::channel(1);
        let (e_tx, _e) = mpsc::channel(1);
        let addr = format!("/ip4/127.0.0.1/tcp/{}", free_tcp_port());
        P2PNode::new(
            &addr,
            NS_LIVE,
            kp,
            batch_tx,
            e_tx,
            Arc::new(std::sync::atomic::AtomicU32::new(0)),
        )
        .await
        .unwrap()
    }

    fn held(
        id: &str,
        key: crate::signing_approvals::ApprovalKey,
    ) -> crate::signing_approvals::ParkedRequest {
        crate::signing_approvals::ParkedRequest {
            request_id: id.into(),
            key,
            from_peer: "peer".into(),
            received: Instant::now(),
        }
    }

    /// Without `--member-peers` no peer may ask for these signatures; with it, only members.
    #[tokio::test]
    async fn operator_signing_requests_need_a_member_list() {
        let mut node = bare_node(Keypair::generate_ed25519()).await;
        let member = PeerId::random();
        let stranger = PeerId::random();
        assert!(!node.operator_signing_peer_allowed(&member, Some(&member)));
        assert!(!node.operator_signing_peer_allowed(&stranger, None));
        node.set_member_peers(Vec::new());
        assert!(
            !node.operator_signing_peer_allowed(&member, Some(&member)),
            "an empty list is no list"
        );
        node.set_member_peers(vec![member]);
        assert!(node.operator_signing_peer_allowed(&member, Some(&member)));
        assert!(!node.operator_signing_peer_allowed(&stranger, Some(&stranger)));
        assert!(!node.operator_signing_peer_allowed(&member, Some(&stranger)));
    }

    /// The approval step: no book → nothing signed; no approval → held; an approval of that exact
    /// content → signed.
    #[tokio::test]
    async fn operator_approval_gates_signing() {
        use crate::signing_approvals::{ApprovalKey, SigningApprovals};
        let mut node = bare_node(Keypair::generate_ed25519()).await;
        let key = ApprovalKey::Governance {
            op: 1,
            mrenclave: [7; 32],
            proposed_epoch: 3,
            prev_allowlist_hash: [8; 32],
        };
        assert!(
            node.operator_approval(held("r0", key)).is_none(),
            "no approval book"
        );

        let (book, _rx) = SigningApprovals::new();
        node.set_signing_approvals(book.clone(), _rx);
        assert!(node.operator_approval(held("r1", key)).is_none());
        assert_eq!(book.pending()["pending"].as_array().unwrap().len(), 1);

        let other = ApprovalKey::Governance {
            op: 1,
            mrenclave: [7; 32],
            proposed_epoch: 4,
            prev_allowlist_hash: [8; 32],
        };
        book.approve(other, Duration::from_secs(60)).unwrap();
        assert!(
            node.operator_approval(held("r2", key)).is_none(),
            "other content"
        );

        book.approve(key, Duration::from_secs(60)).unwrap();
        let got = node
            .operator_approval(held("r3", key))
            .expect("approved content signs");
        assert_eq!(got.request_id, "r3");
    }

    /// End to end on real swarms with a stand-in enclave on the signing node: a member's governance
    /// request is held (the enclave is never asked) until the local operator approves its content,
    /// then signed and answered; a pre-approved repro request and delegation are signed on arrival;
    /// content nobody approved stays held.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn peer_signing_requests_wait_for_local_operator_approval() {
        use crate::signing_approvals::{ApprovalKey, SigningApprovals};
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let route = |hits: std::sync::Arc<AtomicUsize>| {
            post(move |Json(_b): Json<JsonValue>| {
                let hits = hits.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    canned_signature()
                }
            })
        };
        let app = Router::new()
            .route("/v1/admin/mrenclaves/sign-governance", route(hits.clone()))
            .route("/v1/admin/mrenclaves/sign-repro-proof", route(hits.clone()))
            .route("/v1/pool/sign/patha-delegation", route(hits.clone()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let enclave = format!("http://{}/v1", listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let (ka, kb) = (Keypair::generate_ed25519(), Keypair::generate_ed25519());
        let (ida, idb) = (PeerId::from(ka.public()), PeerId::from(kb.public()));
        let peers_a = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let peers_b = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let addr_a = format!("/ip4/127.0.0.1/tcp/{}", free_tcp_port());
        let addr_b = format!("/ip4/127.0.0.1/tcp/{}", free_tcp_port());
        let (bt_a, _bra) = mpsc::channel(16);
        let (et_a, _era) = mpsc::channel(64);
        let mut a = P2PNode::new(&addr_a, NS_LIVE, ka, bt_a, et_a, peers_a.clone())
            .await
            .unwrap();
        a.set_member_peers(vec![ida, idb]);
        let (gov_tx, gov_rx) = mpsc::channel(16);
        a.set_mrenclave_governance_channel(gov_rx);
        let (dl_tx, dl_rx) = mpsc::channel(16);
        a.set_path_a_delegation_channel(dl_rx);

        let (bt_b, _brb) = mpsc::channel(16);
        let (et_b, _erb) = mpsc::channel(64);
        let mut b = P2PNode::new(&addr_b, NS_LIVE, kb, bt_b, et_b, peers_b.clone())
            .await
            .unwrap();
        b.set_member_peers(vec![ida, idb]);
        let mut signer = test_local_signer();
        signer.enclave_url = enclave;
        b.set_local_signer(signer);
        let (book, released) = SigningApprovals::new();
        b.set_signing_approvals(book.clone(), released);
        b.dial(&format!("{addr_a}/p2p/{ida}")).unwrap();
        let ta = tokio::spawn(async move { a.run().await });
        let tb = tokio::spawn(async move { b.run().await });

        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        while (peers_a.load(Ordering::SeqCst) == 0 || peers_b.load(Ordering::SeqCst) == 0)
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(peers_a.load(Ordering::SeqCst) >= 1, "the nodes connect");

        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let gov = |kind: MrenclaveSignKind, mrenclave: [u8; 32], epoch: u64| {
            let (tx, rx) = mpsc::channel(8);
            let relay = MrenclaveGovernanceRelay {
                request_id: format!("mrenclave-gov-test-{}", SEQ.fetch_add(1, Ordering::SeqCst)),
                kind,
                mrenclave,
                op: 1,
                proposed_epoch: epoch,
                prev_allowlist_hash: [9; 32],
                responses_tx: tx,
            };
            (relay, rx)
        };
        // A signed answer on any of these receivers.
        async fn signed(rxs: &mut [mpsc::Receiver<SigningMessage>]) -> bool {
            for rx in rxs.iter_mut() {
                while let Ok(m) = rx.try_recv() {
                    if let SigningMessage::Response {
                        der_signature: Some(_),
                        error: None,
                        ..
                    } = m
                    {
                        return true;
                    }
                }
            }
            false
        }

        // 1. not approved: held, the enclave never asked. Re-sent until the mesh carries one.
        let m1 = [1u8; 32];
        let key1 = ApprovalKey::Governance {
            op: 1,
            mrenclave: m1,
            proposed_epoch: 5,
            prev_allowlist_hash: [9; 32],
        };
        let mut rxs = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while book.pending()["pending"].as_array().unwrap().is_empty()
            && tokio::time::Instant::now() < deadline
        {
            let (relay, rx) = gov(MrenclaveSignKind::Governance, m1, 5);
            gov_tx.send(relay).await.unwrap();
            rxs.push(rx);
            tokio::time::sleep(Duration::from_millis(1000)).await;
        }
        assert!(
            !book.pending()["pending"].as_array().unwrap().is_empty(),
            "the request reached B and is held"
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "nothing signed before approval"
        );
        assert!(!signed(&mut rxs).await);

        // 2. approve its content: the held request is signed and answered.
        let out = book.approve(key1, Duration::from_secs(60)).unwrap();
        assert!(out.released >= 1, "{out:?}");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut got = false;
        while !got && tokio::time::Instant::now() < deadline {
            got = signed(&mut rxs).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            got,
            "the approved held request is answered with a signature"
        );
        assert!(hits.load(Ordering::SeqCst) >= 1);
        assert!(book.pending()["pending"].as_array().unwrap().is_empty());

        // 3. pre-approved repro: signed on arrival, no further step.
        let m2 = [2u8; 32];
        book.approve(
            ApprovalKey::Repro { mrenclave: m2 },
            Duration::from_secs(60),
        )
        .unwrap();
        let (relay, rx) = gov(MrenclaveSignKind::Repro, m2, 0);
        gov_tx.send(relay).await.unwrap();
        let mut rxs = vec![rx];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut got = false;
        while !got && tokio::time::Instant::now() < deadline {
            got = signed(&mut rxs).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(got, "a pre-approved repro request is signed on arrival");

        // 4. pre-approved delegation: signed on arrival.
        let (mn, nonce) = ([3u8; 32], [4u8; 32]);
        book.approve(
            ApprovalKey::Delegation {
                mrenclave_new: mn,
                ceremony_nonce: nonce,
            },
            Duration::from_secs(60),
        )
        .unwrap();
        let (tx, rx) = mpsc::channel(8);
        dl_tx
            .send(PathADelegationRelay {
                request_id: "pa-delegation-test-1".into(),
                mrenclave_new: mn,
                ceremony_nonce: nonce,
                responses_tx: tx,
            })
            .await
            .unwrap();
        let mut rxs = vec![rx];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut got = false;
        while !got && tokio::time::Instant::now() < deadline {
            got = signed(&mut rxs).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(got, "a pre-approved delegation is signed on arrival");

        // 5. the approved governance content with another epoch: held, not signed.
        let before = hits.load(Ordering::SeqCst);
        let (relay, rx) = gov(MrenclaveSignKind::Governance, m1, 6);
        let id = relay.request_id.clone();
        gov_tx.send(relay).await.unwrap();
        let mut rxs = vec![rx];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !book.pending().to_string().contains(&id) && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(book.pending().to_string().contains(&id), "held");
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(hits.load(Ordering::SeqCst), before);
        assert!(!signed(&mut rxs).await);

        // 6. a delegation with a nonce nobody approved: held, not signed.
        let before = hits.load(Ordering::SeqCst);
        let (tx, rx) = mpsc::channel(8);
        dl_tx
            .send(PathADelegationRelay {
                request_id: "pa-delegation-test-2".into(),
                mrenclave_new: mn,
                ceremony_nonce: [5u8; 32],
                responses_tx: tx,
            })
            .await
            .unwrap();
        let mut rxs = vec![rx];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !book.pending().to_string().contains("pa-delegation-test-2")
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            book.pending().to_string().contains("pa-delegation-test-2"),
            "held"
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(hits.load(Ordering::SeqCst), before);
        assert!(!signed(&mut rxs).await);
        ta.abort();
        tb.abort();
    }
}
