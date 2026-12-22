// Allowed because the `pub` API of this module is consumed by an
// admin endpoint that lands in a follow-on commit alongside the
// C++ REST endpoints in EthSignerEnclave/server/server.cpp. Until
// those endpoints exist, the production driver has no caller and
// every public item appears dead. Tests in this file exercise the
// full state machine, so the logic IS covered — the lint just
// can't see consumers from cargo check on the binary target.
#![allow(dead_code)]

//! REQ-8 Path A migration ceremony driver — orchestrator state machine.
//!
//! Runs on the operator's machine after `node-deploy --side-by-side`
//! has brought NEW enclave alive on port 9089 alongside OLD on 9088.
//! Drives the six-step ceremony defined in `docs/audit/REQ-7.md` §3.3:
//!
//!   1. Quorum agrees on MRENCLAVE_new (out-of-band — pre-condition).
//!   2. NEW enclave running side-by-side (pre-condition).
//!   3. NEW generates ephemeral migration keypair + LA report.
//!   4. OLD verifies + delegation quorum + encrypts state + emits LA report.
//!   5. NEW decrypts state + re-seals + writes M4 manifest LAST + emits
//!      completion LA report.
//!   6. OLD verifies completion → seals retired-marker + flips flag.
//!
//! The driver is **abstract over the enclave HTTP client** via the
//! `EnclaveApi` trait. Production uses a real HTTPS client targeting
//! the C++ server's `/v1/path-a/*` REST endpoints (those endpoints
//! land in a follow-on integration commit alongside on-hardware E2E
//! tests). Tests use a deterministic mock — see the `tests` module
//! at the bottom of this file.

use anyhow::{anyhow, Result};
use async_trait::async_trait;

/// Inputs the operator (or higher-level admin endpoint) gives the
/// ceremony driver.
#[derive(Debug, Clone)]
pub struct CeremonyParams {
    /// Hex-encoded 32-byte MRENCLAVE the operator quorum agreed on.
    pub expected_mrenclave_new: String,
    /// Base URL of OLD's enclave REST API (typically https://localhost:9088).
    pub old_api_base: String,
    /// Base URL of NEW's enclave REST API (typically https://localhost:9089).
    pub new_api_base: String,
    /// REQ-β4.2 (OPS gate, `feedback_rehearse_before_irreversible`): when true,
    /// rehearse the failure-prone middle — export → import → durability — and
    /// STOP before step 6 (OLD sealing its retired-marker, the point of no
    /// return). Proves the migration works on the REAL state without ever
    /// retiring OLD; the real run is gated on a dry-run PASS. NOTE: full
    /// OLD-inertness (export skipping the durable recent-nonce record) and the
    /// NEW-reset land with the paired enclave increment; until then a dry-run
    /// uses a fresh nonce (so it never blocks the real run — different nonce)
    /// and the operator clears perp-next/accounts before the real ceremony.
    pub dry_run: bool,
    /// Log mode: the cut `log-cut-preflight` printed (the seq and chain hash every member holds,
    /// quiesced). The driver checks OLD's head against it before the export and sends it in the
    /// export request (`expected_log_seq`, `expected_log_chain_hash_hex`), dry runs included. A
    /// log-mode OLD with no cut is refused; a cut given to an OLD that does not run the log too.
    pub expected_log_cut: Option<LogCut>,
    /// The governance bundle authorizing this migration (`sign-patha-migrate-descriptor`, combined):
    /// NEW refuses to import without it (-179). Sent as is; the enclave is the one that checks it.
    pub migration_gov_sigs: Vec<u8>,
}

/// The replicated-log position an export is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogCut {
    pub seq: u64,
    pub chain_hash: [u8; 32],
}

impl LogCut {
    /// From the operator's request: both fields or neither.
    pub fn from_parts(seq: Option<u64>, chain_hash_hex: Option<&str>) -> Result<Option<LogCut>> {
        match (seq, chain_hash_hex) {
            (None, None) => Ok(None),
            (Some(seq), Some(h)) => {
                let chain_hash = decode_hex_32(h)
                    .ok_or_else(|| anyhow!("expected_log_chain_hash_hex is not 64-char hex"))?;
                Ok(Some(LogCut { seq, chain_hash }))
            }
            _ => Err(anyhow!(
                "expected_log_seq and expected_log_chain_hash_hex go together (both from \
                 log-cut-preflight)"
            )),
        }
    }
}

/// OLD's replicated-log head as the export gate reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OldLogHead {
    pub seq: u64,
    pub chain_hash: [u8; 32],
    pub builder_open: bool,
    pub fenced: bool,
}

/// The orchestrator's own check before an export: OLD's state is exactly the cut the members agreed
/// on. `head` is `None` when OLD does not run the log (legacy mode). An enclave that also binds the
/// cut checks it again inside; an earlier one ignores the fields, so this check is the one that holds
/// for the first upgrade out of it.
pub fn export_cut_gate(head: Option<&OldLogHead>, cut: Option<&LogCut>) -> Result<()> {
    match (head, cut) {
        (None, None) => Ok(()),
        (None, Some(_)) => Err(anyhow!(
            "a log cut was given but OLD does not run the replicated log; drop \
             expected_log_seq/expected_log_chain_hash_hex or point at the right enclave"
        )),
        (Some(h), None) => Err(anyhow!(
            "OLD runs the replicated log (head seq {}): a log-mode export needs the cut; quiesce, \
             run log-cut-preflight and pass expected_log_seq and expected_log_chain_hash_hex",
            h.seq
        )),
        (Some(h), Some(c)) => {
            if h.fenced {
                return Err(anyhow!(
                    "OLD's log is fenced at seq {}: it cannot export; repair the node first",
                    h.seq
                ));
            }
            if h.builder_open {
                return Err(anyhow!(
                    "OLD has a batch open at seq {}: quiesce (log-quiesce) and wait for it to \
                     close, then re-run log-cut-preflight",
                    h.seq
                ));
            }
            if h.seq != c.seq || h.chain_hash != c.chain_hash {
                return Err(anyhow!(
                    "OLD's head is seq {} chain {}, the cut is seq {} chain {}: the log moved or \
                     the cut is from another run; re-run log-cut-preflight",
                    h.seq,
                    hex_lower(&h.chain_hash),
                    c.seq,
                    hex_lower(&c.chain_hash)
                ));
            }
            Ok(())
        }
    }
}

fn hex_lower(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Outputs the driver returns on successful ceremony completion.
#[derive(Debug, Clone)]
pub struct CeremonySuccess {
    pub ceremony_nonce_hex: String,
    pub mrenclave_new_hex: String,
    /// Hex-encoded 32-byte SHA-256 of the MigrationPayload plaintext.
    /// Useful in operator logs for cross-correlation against OLD's
    /// retired-marker forensic record.
    pub manifest_hash_hex: String,
    /// True if this was a dry-run rehearsal that stopped before step 6:
    /// export + import + durability were exercised, but OLD was NOT retired
    /// (no point of no return crossed). False for a completed real ceremony.
    pub dry_run: bool,
}

/// Phase the ceremony is currently in. Used for operator visibility
/// (status endpoint, logs) and for resuming after an orchestrator
/// process restart (out of scope for this commit — restart aborts
/// the ceremony; operator retries with fresh ceremony_nonce).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CeremonyState {
    /// Initial — no ecall has been issued yet.
    Idle,
    /// Asked NEW for its target_info + (independently) generated a
    /// ceremony_nonce.
    PreparingHandshake,
    /// Asked NEW to generate the migration keypair (step 3); awaiting
    /// peer_pk_compressed + la_report_of_new.
    KeypairRequested,
    /// Collecting M-of-N delegation signatures from operator quorum
    /// via libp2p signing-relay (step 1 in spec; orchestrator calls
    /// it after step 3 because we need ceremony_nonce in the message).
    CollectingDelegation,
    /// Asked OLD to export state (step 4); awaiting ciphertext + tag
    /// + ephemeral_pk + la_report_of_old.
    ExportRequested,
    /// Asked NEW to import state (step 5); awaiting completion report.
    ImportRequested,
    /// Asked OLD to verify import confirmation (step 6); awaiting
    /// retired-flag flip.
    ConfirmationRequested,
    /// Ceremony finished successfully. OLD is retired (in-memory +
    /// sealed marker); NEW is the active enclave. Operator should
    /// run promotion sequence per docs/path-a-runbook.
    Succeeded,
    /// Dry-run rehearsal complete (REQ-β4.2) — export + import + durability all
    /// passed and OLD was NOT retired (step 6 deliberately skipped). No point of
    /// no return crossed; safe to proceed to the real ceremony (gated on this).
    DryRunComplete,
    /// Ceremony aborted. Distinct from Idle so an admin-status endpoint
    /// can distinguish «never started» from «started and rolled back».
    Failed,
}

/// HTTP-API surface the driver uses to talk to OLD + NEW enclaves
/// + the libp2p signing-relay. Trait-abstracted so tests can mock
/// without spinning up real SGX enclaves. Production implementation
/// (lands with the C++ REST endpoints commit) wraps reqwest +
/// existing libp2p signer.
///
/// `export_state` and `import_state` each take ~8 arguments because
/// the underlying ecalls do — they're a verbatim mirror of the EDL
/// signatures, packed into a Rust trait. Bundling args into a struct
/// would obscure that mapping; we accept the lint exception in the
/// name of trait/EDL parity.
#[async_trait]
#[allow(clippy::too_many_arguments)]
pub trait EnclaveApi: Send + Sync {
    /// GET /v1/path-a/target-info on the given enclave base. Returns
    /// 512-byte sgx_target_info_t.
    async fn get_target_info(&self, base: &str) -> Result<Vec<u8>>;

    /// POST /v1/path-a/generate-keypair on NEW. Returns
    /// (peer_pk_compressed [33], la_report_of_new [432]).
    async fn generate_keypair(
        &self,
        new_base: &str,
        expected_mrenclave_old: &[u8; 32],
        ceremony_nonce: &[u8; 32],
        target_info_of_old: &[u8; 512],
    ) -> Result<(Vec<u8>, Vec<u8>)>;

    /// Collect M-of-N delegation signatures via libp2p signing-relay.
    /// Returns the wire-format delegation_bundle bytes (v1 layout per
    /// REQ-7 amendment 2026-05-07 (b)).
    async fn collect_delegation_bundle(
        &self,
        mrenclave_new: &[u8; 32],
        ceremony_nonce: &[u8; 32],
    ) -> Result<Vec<u8>>;

    /// POST /v1/path-a/export-state on OLD. Returns
    /// (ciphertext_blob, ephemeral_pk [33], tag [16], la_report_old [432]).
    /// The ciphertext_blob is the wire format defined in REQ-7
    /// amendment (b): manifest_hash(32) || iv(12) || gcm_ct(N).
    async fn export_state(
        &self,
        old_base: &str,
        target_info_of_new: &[u8; 512],
        la_report_of_new: &[u8; 432],
        expected_mrenclave_new: &[u8; 32],
        ceremony_nonce: &[u8; 32],
        peer_pk_compressed: &[u8; 33],
        delegation_bundle: &[u8],
        // REQ-β4.2: when true the OLD enclave produces the ciphertext + LA
        // report but skips the durable nonce record + pending-migration arming
        // (OPS-AM-1 inertness). The dry-run ceremony passes params.dry_run here.
        dry_run: bool,
        // Log mode: the cut the export is bound to (sent as expected_log_seq and
        // expected_log_chain_hash_hex; an enclave that predates them ignores them).
        expected_log_cut: Option<&LogCut>,
    ) -> Result<ExportResult>;

    /// OLD's replicated-log head (`GET /v1/perp/log/head`), or `None` when OLD does not run the log.
    async fn old_log_head(&self, old_base: &str) -> Result<Option<OldLogHead>>;

    /// POST /v1/path-a/import-state on NEW. Returns the completion
    /// LA report (432 bytes).
    async fn import_state(
        &self,
        new_base: &str,
        target_info_of_old: &[u8; 512],
        la_report_of_old: &[u8; 432],
        ceremony_nonce: &[u8; 32],
        ciphertext: &[u8],
        ephemeral_pk: &[u8; 33],
        tag: &[u8; 16],
        gov_sigs: &[u8],
    ) -> Result<Vec<u8>>;

    /// POST /v1/path-a/verify-confirmation on OLD. Returns Ok(()) on
    /// success; Err on any verification failure.
    async fn verify_import_confirmation(
        &self,
        old_base: &str,
        completion_la_report: &[u8; 432],
        expected_blob_hash: &[u8; 32],
        expected_ceremony_nonce: &[u8; 32],
        expected_manifest_hash: &[u8; 32],
    ) -> Result<()>;
}

#[derive(Debug, Clone)]
pub struct ExportResult {
    pub ciphertext: Vec<u8>,
    pub ephemeral_pk: [u8; 33],
    pub tag: [u8; 16],
    pub la_report_old: [u8; 432],
}

pub struct CeremonyDriver<A: EnclaveApi> {
    api: A,
    state: CeremonyState,
}

impl<A: EnclaveApi> CeremonyDriver<A> {
    pub fn new(api: A) -> Self {
        Self {
            api,
            state: CeremonyState::Idle,
        }
    }

    pub fn state(&self) -> CeremonyState {
        self.state
    }

    /// Drive the ceremony to completion. Each phase transitions
    /// `self.state` so an outside observer (admin status endpoint,
    /// logger) can see progress. Failure transitions to Failed and
    /// returns the underlying error — the operator must restart with
    /// a fresh nonce per §3.6 since recent_ceremony_nonces marks
    /// this nonce as consumed.
    pub async fn run(&mut self, params: &CeremonyParams) -> Result<CeremonySuccess> {
        let result = self.run_inner(params).await;
        if result.is_err() {
            self.state = CeremonyState::Failed;
        }
        result
    }

    async fn run_inner(&mut self, params: &CeremonyParams) -> Result<CeremonySuccess> {
        self.state = CeremonyState::PreparingHandshake;

        // Decode operator-supplied MRENCLAVE_new.
        let mrenclave_new = decode_hex_32(&params.expected_mrenclave_new)
            .ok_or_else(|| anyhow!("expected_mrenclave_new not 64-char hex"))?;

        // Generate fresh ceremony_nonce (32 random bytes). The OLD
        // enclave's recent_ceremony_nonces set guarantees freshness
        // per §3.6 amendment.
        let ceremony_nonce = generate_ceremony_nonce();

        // Log mode: refuse at once when OLD is not at the agreed cut (nothing has been asked of
        // either enclave yet); checked again right before the export.
        let head = self.api.old_log_head(&params.old_api_base).await?;
        export_cut_gate(head.as_ref(), params.expected_log_cut.as_ref())?;

        // Get OLD's target_info — NEW packs report addressed to OLD.
        let target_info_of_old_vec = self.api.get_target_info(&params.old_api_base).await?;
        let target_info_of_old = vec_to_array_512(target_info_of_old_vec)?;

        // Get NEW's target_info — OLD will pack its outgoing LA report
        // (§3.4 c amendment) addressed to NEW.
        let target_info_of_new_vec = self.api.get_target_info(&params.new_api_base).await?;
        let target_info_of_new = vec_to_array_512(target_info_of_new_vec)?;

        // OLD's MRENCLAVE — for NEW's expected_mrenclave_old check at
        // step 3. Derive from OLD's target_info bytes.
        let mrenclave_old = mrenclave_from_target_info(&target_info_of_old);

        // Step 3: NEW generates migration keypair.
        self.state = CeremonyState::KeypairRequested;
        let (peer_pk_vec, la_report_of_new_vec) = self
            .api
            .generate_keypair(
                &params.new_api_base,
                &mrenclave_old,
                &ceremony_nonce,
                &target_info_of_old,
            )
            .await?;
        let peer_pk = vec_to_array_33(peer_pk_vec)?;
        let la_report_of_new = vec_to_array_432(la_report_of_new_vec)?;

        // Step 1 (deferred to here so we have ceremony_nonce):
        // collect delegation signatures from operator quorum.
        self.state = CeremonyState::CollectingDelegation;
        let delegation_bundle = self
            .api
            .collect_delegation_bundle(&mrenclave_new, &ceremony_nonce)
            .await?;

        // Step 4: OLD exports state, still at the cut.
        let head = self.api.old_log_head(&params.old_api_base).await?;
        export_cut_gate(head.as_ref(), params.expected_log_cut.as_ref())?;
        self.state = CeremonyState::ExportRequested;
        let export = self
            .api
            .export_state(
                &params.old_api_base,
                &target_info_of_new,
                &la_report_of_new,
                &mrenclave_new,
                &ceremony_nonce,
                &peer_pk,
                &delegation_bundle,
                params.dry_run,
                params.expected_log_cut.as_ref(),
            )
            .await?;

        // The ciphertext blob carries manifest_hash as its first 32
        // bytes (per amendment (b) wire layout). Driver doesn't need
        // to inspect it cryptographically — the enclaves do — but we
        // capture it for the confirmation handshake at step 6 +
        // operator log forensics.
        if export.ciphertext.len() < 44 {
            return Err(anyhow!(
                "OLD export returned ciphertext shorter than wire-prefix (44 bytes); \
                 got {} bytes",
                export.ciphertext.len()
            ));
        }
        let mut manifest_hash = [0u8; 32];
        manifest_hash.copy_from_slice(&export.ciphertext[..32]);

        // Compute SHA-256 of the wire ciphertext blob. OLD captured the
        // same hash at end-of-export (g_pending_migration_old.ciphertext_hash);
        // step 6 verifies our value matches.
        let blob_hash = sha256(&export.ciphertext);

        // Step 5: NEW imports state.
        self.state = CeremonyState::ImportRequested;
        let completion_la_report_vec = self
            .api
            .import_state(
                &params.new_api_base,
                &target_info_of_old,
                &export.la_report_old,
                &ceremony_nonce,
                &export.ciphertext,
                &export.ephemeral_pk,
                &export.tag,
                &params.migration_gov_sigs,
            )
            .await?;
        let completion_la_report = vec_to_array_432(completion_la_report_vec)?;

        // REQ-β4.2 dry-run gate: the entire failure-prone path is now proven on
        // the REAL state — export (capacity), import (decrypt + reseal), M3
        // durability self-check. STOP here. OLD is NEVER asked to seal its
        // retired-marker (step 6), so no point of no return is crossed and the
        // rehearsal is safe. The real run is gated on this outcome.
        if params.dry_run {
            self.state = CeremonyState::DryRunComplete;
            return Ok(CeremonySuccess {
                ceremony_nonce_hex: hex_encode(&ceremony_nonce),
                mrenclave_new_hex: hex_encode(&mrenclave_new),
                manifest_hash_hex: hex_encode(&manifest_hash),
                dry_run: true,
            });
        }

        // Step 6: OLD verifies completion + transitions to retired.
        // ⚠ POINT OF NO RETURN — reached only on a real (non-dry-run) ceremony.
        self.state = CeremonyState::ConfirmationRequested;
        self.api
            .verify_import_confirmation(
                &params.old_api_base,
                &completion_la_report,
                &blob_hash,
                &ceremony_nonce,
                &manifest_hash,
            )
            .await?;

        self.state = CeremonyState::Succeeded;
        Ok(CeremonySuccess {
            ceremony_nonce_hex: hex_encode(&ceremony_nonce),
            mrenclave_new_hex: hex_encode(&mrenclave_new),
            manifest_hash_hex: hex_encode(&manifest_hash),
            dry_run: false,
        })
    }
}

// ── helper functions ───────────────────────────────────────────────

fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let bytes = hex::decode(s).ok()?;
    let mut out = [0u8; 32];
    if bytes.len() != 32 {
        return None;
    }
    out.copy_from_slice(&bytes);
    Some(out)
}

fn hex_encode(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

fn generate_ceremony_nonce() -> [u8; 32] {
    use rand::RngCore;
    let mut nonce = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut nonce);
    nonce
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(bytes);
    let r = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&r);
    out
}

fn vec_to_array_33(v: Vec<u8>) -> Result<[u8; 33]> {
    if v.len() != 33 {
        return Err(anyhow!("expected 33 bytes, got {}", v.len()));
    }
    let mut out = [0u8; 33];
    out.copy_from_slice(&v);
    Ok(out)
}

fn vec_to_array_432(v: Vec<u8>) -> Result<[u8; 432]> {
    if v.len() != 432 {
        return Err(anyhow!(
            "expected 432 bytes (sgx_report_t), got {}",
            v.len()
        ));
    }
    let mut out = [0u8; 432];
    out.copy_from_slice(&v);
    Ok(out)
}

fn vec_to_array_512(v: Vec<u8>) -> Result<[u8; 512]> {
    if v.len() != 512 {
        return Err(anyhow!(
            "expected 512 bytes (sgx_target_info_t), got {}",
            v.len()
        ));
    }
    let mut out = [0u8; 512];
    out.copy_from_slice(&v);
    Ok(out)
}

/// Extract MRENCLAVE from sgx_target_info_t. Per SGX SDK layout, the
/// 32-byte mr_enclave field is at offset 0 of sgx_target_info_t. This
/// is stable across SDK versions (the struct is part of the EREPORT
/// contract).
fn mrenclave_from_target_info(target_info: &[u8; 512]) -> [u8; 32] {
    let mut mr = [0u8; 32];
    mr.copy_from_slice(&target_info[..32]);
    mr
}

// ── tests ─────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// Mock EnclaveApi that records every call + returns
    /// configurable responses. Lets us assert the driver issued
    /// the right call sequence with the right arguments.
    ///
    /// Default isn't derived because Rust's std blanket-impl for
    /// `[T; N]: Default` stops at N=32. We've got 33-byte and
    /// 432-byte and 512-byte arrays; happy_path_mock() below is the
    /// canonical constructor.
    #[derive(Clone)]
    struct MockApi {
        calls: Arc<Mutex<Vec<String>>>,
        old_target_info: [u8; 512],
        new_target_info: [u8; 512],
        peer_pk: [u8; 33],
        la_report_new: [u8; 432],
        la_report_old: [u8; 432],
        completion_report: [u8; 432],
        delegation_bundle: Vec<u8>,
        ciphertext: Vec<u8>,
        tag: [u8; 16],
        ephemeral_pk: [u8; 33],
        // When set, these injection points cause the next matching
        // call to return Err — exercises the driver's failure path.
        fail_on_step: Option<&'static str>,
        /// OLD's log head, one answer per read (the last repeats); empty = legacy (no log).
        old_heads: Arc<Mutex<Vec<OldLogHead>>>,
        /// The cut each export carried.
        exported_cut: Arc<Mutex<Vec<Option<LogCut>>>>,
        /// The governance bundle the import carried.
        import_gov_sigs: Arc<Mutex<Vec<u8>>>,
    }

    fn record(calls: &Arc<Mutex<Vec<String>>>, step: &str) {
        calls.lock().unwrap().push(step.to_string());
    }

    fn maybe_fail(fail: Option<&'static str>, step: &str) -> Result<()> {
        if fail == Some(step) {
            Err(anyhow!("mock injection: fail at {step}"))
        } else {
            Ok(())
        }
    }

    #[async_trait]
    impl EnclaveApi for MockApi {
        async fn get_target_info(&self, base: &str) -> Result<Vec<u8>> {
            record(&self.calls, &format!("get_target_info:{base}"));
            maybe_fail(self.fail_on_step, "get_target_info")?;
            if base.contains("9088") {
                Ok(self.old_target_info.to_vec())
            } else {
                Ok(self.new_target_info.to_vec())
            }
        }

        async fn generate_keypair(
            &self,
            _new_base: &str,
            _expected_mrenclave_old: &[u8; 32],
            _ceremony_nonce: &[u8; 32],
            _target_info_of_old: &[u8; 512],
        ) -> Result<(Vec<u8>, Vec<u8>)> {
            record(&self.calls, "generate_keypair");
            maybe_fail(self.fail_on_step, "generate_keypair")?;
            Ok((self.peer_pk.to_vec(), self.la_report_new.to_vec()))
        }

        async fn collect_delegation_bundle(
            &self,
            _mrenclave_new: &[u8; 32],
            _ceremony_nonce: &[u8; 32],
        ) -> Result<Vec<u8>> {
            record(&self.calls, "collect_delegation_bundle");
            maybe_fail(self.fail_on_step, "collect_delegation_bundle")?;
            Ok(self.delegation_bundle.clone())
        }

        async fn export_state(
            &self,
            _old_base: &str,
            _target_info_of_new: &[u8; 512],
            _la_report_of_new: &[u8; 432],
            _expected_mrenclave_new: &[u8; 32],
            _ceremony_nonce: &[u8; 32],
            _peer_pk_compressed: &[u8; 33],
            _delegation_bundle: &[u8],
            _dry_run: bool,
            expected_log_cut: Option<&LogCut>,
        ) -> Result<ExportResult> {
            self.exported_cut
                .lock()
                .unwrap()
                .push(expected_log_cut.copied());
            record(&self.calls, "export_state");
            maybe_fail(self.fail_on_step, "export_state")?;
            Ok(ExportResult {
                ciphertext: self.ciphertext.clone(),
                ephemeral_pk: self.ephemeral_pk,
                tag: self.tag,
                la_report_old: self.la_report_old,
            })
        }

        async fn old_log_head(&self, _old_base: &str) -> Result<Option<OldLogHead>> {
            let mut h = self.old_heads.lock().unwrap();
            Ok(match h.len() {
                0 => None,
                1 => Some(h[0]),
                _ => Some(h.remove(0)),
            })
        }

        async fn import_state(
            &self,
            _new_base: &str,
            _target_info_of_old: &[u8; 512],
            _la_report_of_old: &[u8; 432],
            _ceremony_nonce: &[u8; 32],
            _ciphertext: &[u8],
            _ephemeral_pk: &[u8; 33],
            _tag: &[u8; 16],
            gov_sigs: &[u8],
        ) -> Result<Vec<u8>> {
            record(&self.calls, "import_state");
            *self.import_gov_sigs.lock().unwrap() = gov_sigs.to_vec();
            maybe_fail(self.fail_on_step, "import_state")?;
            Ok(self.completion_report.to_vec())
        }

        async fn verify_import_confirmation(
            &self,
            _old_base: &str,
            _completion_la_report: &[u8; 432],
            _expected_blob_hash: &[u8; 32],
            _expected_ceremony_nonce: &[u8; 32],
            _expected_manifest_hash: &[u8; 32],
        ) -> Result<()> {
            record(&self.calls, "verify_import_confirmation");
            maybe_fail(self.fail_on_step, "verify_import_confirmation")?;
            Ok(())
        }
    }

    fn happy_path_mock() -> MockApi {
        // Construct a synthetic-but-valid mock state. The driver
        // doesn't validate cryptographic content of these bytes —
        // it routes them between OLD and NEW. So fixed dummy values
        // are sufficient to exercise the state-machine logic.
        let mut ciphertext = vec![0u8; 44 + 256]; // wire prefix (44) + body
                                                  // Synthetic manifest_hash in the first 32 bytes of ciphertext.
        for (i, b) in ciphertext.iter_mut().enumerate().take(32) {
            *b = (i as u8).wrapping_mul(7);
        }
        // Synthetic IV in next 12 bytes.
        for (offset, b) in ciphertext.iter_mut().enumerate().skip(32).take(12) {
            *b = (offset as u8).wrapping_mul(11);
        }

        MockApi {
            calls: Default::default(),
            old_target_info: [0xAA; 512],
            new_target_info: [0xBB; 512],
            peer_pk: [0xCC; 33],
            la_report_new: [0xDD; 432],
            la_report_old: [0xEE; 432],
            completion_report: [0xFF; 432],
            delegation_bundle: vec![0x11; 128],
            ciphertext,
            tag: [0x22; 16],
            ephemeral_pk: [0x33; 33],
            fail_on_step: None,
            old_heads: Default::default(),
            exported_cut: Default::default(),
            import_gov_sigs: Default::default(),
        }
    }

    fn happy_params() -> CeremonyParams {
        CeremonyParams {
            expected_mrenclave_new: "00".repeat(32),
            old_api_base: "https://localhost:9088".into(),
            new_api_base: "https://localhost:9089".into(),
            dry_run: false,
            expected_log_cut: None,
            migration_gov_sigs: vec![0x5A; 64],
        }
    }

    #[tokio::test]
    async fn the_import_carries_the_migration_authorization() {
        for dry_run in [false, true] {
            let mock = happy_path_mock();
            let sent = mock.import_gov_sigs.clone();
            let mut driver = CeremonyDriver::new(mock);
            let params = CeremonyParams {
                dry_run,
                ..happy_params()
            };
            driver.run(&params).await.unwrap();
            assert_eq!(*sent.lock().unwrap(), vec![0x5A; 64], "dry_run {dry_run}");
        }
    }

    fn head(seq: u64, chain: u8) -> OldLogHead {
        OldLogHead {
            seq,
            chain_hash: [chain; 32],
            builder_open: false,
            fenced: false,
        }
    }

    const CUT: LogCut = LogCut {
        seq: 41,
        chain_hash: [0xC4; 32],
    };

    #[test]
    fn the_export_cut_gate_refuses_each_mismatch() {
        let at = head(41, 0xC4);
        assert!(export_cut_gate(None, None).is_ok(), "legacy mode");
        assert!(export_cut_gate(Some(&at), Some(&CUT)).is_ok());
        let cases: [(Option<OldLogHead>, Option<LogCut>, &str); 6] = [
            (None, Some(CUT), "does not run the replicated log"),
            (Some(at), None, "needs the cut"),
            (Some(OldLogHead { fenced: true, ..at }), Some(CUT), "fenced"),
            (
                Some(OldLogHead {
                    builder_open: true,
                    ..at
                }),
                Some(CUT),
                "batch open",
            ),
            (Some(head(42, 0xC4)), Some(CUT), "re-run log-cut-preflight"),
            (Some(head(41, 0xC5)), Some(CUT), "re-run log-cut-preflight"),
        ];
        for (h, c, want) in cases {
            let e = export_cut_gate(h.as_ref(), c.as_ref()).unwrap_err();
            assert!(e.to_string().contains(want), "{h:?} {c:?}: {e}");
        }
    }

    #[test]
    fn the_cut_comes_whole_or_not_at_all() {
        assert_eq!(LogCut::from_parts(None, None).unwrap(), None);
        assert_eq!(
            LogCut::from_parts(Some(41), Some(&"c4".repeat(32))).unwrap(),
            Some(CUT)
        );
        assert!(LogCut::from_parts(Some(41), None).is_err());
        assert!(LogCut::from_parts(None, Some(&"c4".repeat(32))).is_err());
        assert!(LogCut::from_parts(Some(41), Some("c4")).is_err());
    }

    /// Log mode: the cut is checked before anything is asked of either enclave and again right
    /// before the export, and the export carries it, dry runs included.
    #[tokio::test]
    async fn a_log_mode_ceremony_exports_at_the_cut_and_sends_it() {
        for dry_run in [false, true] {
            let mock = happy_path_mock();
            *mock.old_heads.lock().unwrap() = vec![head(41, 0xC4)];
            let sent = mock.exported_cut.clone();
            let mut driver = CeremonyDriver::new(mock);
            let params = CeremonyParams {
                dry_run,
                expected_log_cut: Some(CUT),
                ..happy_params()
            };
            driver.run(&params).await.unwrap();
            assert_eq!(*sent.lock().unwrap(), vec![Some(CUT)], "dry_run {dry_run}");
        }
        // a legacy ceremony sends no cut
        let mock = happy_path_mock();
        let sent = mock.exported_cut.clone();
        CeremonyDriver::new(mock)
            .run(&happy_params())
            .await
            .unwrap();
        assert_eq!(*sent.lock().unwrap(), vec![None]);
    }

    #[tokio::test]
    async fn a_log_mode_ceremony_without_the_cut_asks_nothing_of_either_enclave() {
        let mock = happy_path_mock();
        *mock.old_heads.lock().unwrap() = vec![head(41, 0xC4)];
        let calls = mock.calls.clone();
        let mut driver = CeremonyDriver::new(mock);
        let e = driver.run(&happy_params()).await.unwrap_err();
        assert!(e.to_string().contains("needs the cut"), "{e}");
        assert_eq!(driver.state(), CeremonyState::Failed);
        assert!(
            calls.lock().unwrap().is_empty(),
            "{:?}",
            calls.lock().unwrap()
        );
    }

    /// The log moved between the first check and the export (the cluster was resumed, or a batch
    /// landed): the export is not asked for.
    #[tokio::test]
    async fn a_head_that_moved_before_the_export_stops_the_ceremony() {
        let mock = happy_path_mock();
        *mock.old_heads.lock().unwrap() = vec![head(41, 0xC4), head(42, 0xD0)];
        let calls = mock.calls.clone();
        let mut driver = CeremonyDriver::new(mock);
        let params = CeremonyParams {
            expected_log_cut: Some(CUT),
            ..happy_params()
        };
        let e = driver.run(&params).await.unwrap_err();
        assert!(e.to_string().contains("re-run log-cut-preflight"), "{e}");
        assert!(!calls.lock().unwrap().iter().any(|c| c == "export_state"));
    }

    #[tokio::test]
    async fn happy_path_runs_six_phases_in_order() {
        let mock = happy_path_mock();
        let calls = mock.calls.clone();
        let mut driver = CeremonyDriver::new(mock);
        let result = driver.run(&happy_params()).await.unwrap();

        assert_eq!(driver.state(), CeremonyState::Succeeded);
        assert_eq!(result.mrenclave_new_hex, "00".repeat(32));

        let calls = calls.lock().unwrap().clone();
        // Expected call sequence:
        //   get_target_info (OLD), get_target_info (NEW),
        //   generate_keypair (NEW), collect_delegation_bundle,
        //   export_state (OLD), import_state (NEW),
        //   verify_import_confirmation (OLD)
        assert_eq!(calls.len(), 7, "got call sequence: {calls:?}");
        assert!(calls[0].starts_with("get_target_info:https://localhost:9088"));
        assert!(calls[1].starts_with("get_target_info:https://localhost:9089"));
        assert_eq!(calls[2], "generate_keypair");
        assert_eq!(calls[3], "collect_delegation_bundle");
        assert_eq!(calls[4], "export_state");
        assert_eq!(calls[5], "import_state");
        assert_eq!(calls[6], "verify_import_confirmation");
    }

    #[tokio::test]
    async fn dry_run_stops_before_step6_retire() {
        // OPS-AM-1 core: a dry-run exercises export + import + durability on the
        // real path but must NEVER reach step 6 (OLD sealing its retired-marker
        // — the point of no return).
        let mock = happy_path_mock();
        let calls = mock.calls.clone();
        let mut driver = CeremonyDriver::new(mock);
        let params = CeremonyParams {
            dry_run: true,
            ..happy_params()
        };
        let result = driver.run(&params).await.unwrap();

        assert!(result.dry_run, "outcome must be flagged as a dry-run");
        assert_eq!(driver.state(), CeremonyState::DryRunComplete);

        let calls = calls.lock().unwrap().clone();
        // Steps 1-5 run (through import); step 6 must NOT: 6 calls, not 7.
        assert_eq!(calls.len(), 6, "dry-run runs 6 API calls, not 7: {calls:?}");
        assert_eq!(calls[4], "export_state");
        assert_eq!(calls[5], "import_state");
        assert!(
            !calls.iter().any(|c| c == "verify_import_confirmation"),
            "POINT OF NO RETURN: verify_import_confirmation must NEVER fire in a dry-run"
        );
    }

    #[tokio::test]
    async fn invalid_mrenclave_hex_rejects_fast() {
        let mock = happy_path_mock();
        let calls = mock.calls.clone();
        let mut driver = CeremonyDriver::new(mock);
        let bad = CeremonyParams {
            expected_mrenclave_new: "not-hex".into(),
            ..happy_params()
        };
        let err = driver.run(&bad).await.unwrap_err();
        assert!(err.to_string().contains("expected_mrenclave_new"));
        assert_eq!(driver.state(), CeremonyState::Failed);
        // Should reject before issuing any API call.
        assert!(calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn export_failure_aborts_at_export_phase() {
        let mut mock = happy_path_mock();
        mock.fail_on_step = Some("export_state");
        let mut driver = CeremonyDriver::new(mock);
        let err = driver.run(&happy_params()).await.unwrap_err();
        assert!(err.to_string().contains("fail at export_state"));
        assert_eq!(driver.state(), CeremonyState::Failed);
    }

    #[tokio::test]
    async fn import_failure_does_not_call_verify_confirmation() {
        let mock_inner = MockApi {
            fail_on_step: Some("import_state"),
            ..happy_path_mock()
        };
        let calls = mock_inner.calls.clone();
        let mut driver = CeremonyDriver::new(mock_inner);
        let _ = driver.run(&happy_params()).await;
        let calls = calls.lock().unwrap().clone();
        // OLD's verify_import_confirmation must NOT fire if NEW's
        // import failed — the spec invariant is OLD only zeroises
        // on receipt of a valid completion report. The driver must
        // surface the import error without forwarding to OLD.
        assert!(!calls.iter().any(|c| c == "verify_import_confirmation"));
        assert_eq!(driver.state(), CeremonyState::Failed);
    }

    #[tokio::test]
    async fn confirmation_failure_leaves_old_unscrubbed() {
        // From OLD's perspective: a failed verify_import_confirmation
        // (e.g., manifest_hash mismatch) means OLD does NOT seal the
        // retired-marker, does NOT flip the in-memory flag, and stays
        // fully operational. The 5-min timeout per §3.5 M2 lets the
        // operator retry. From the driver's perspective: surface the
        // error without retrying — the recent_nonces set has already
        // consumed this nonce on both sides.
        let mut mock = happy_path_mock();
        mock.fail_on_step = Some("verify_import_confirmation");
        let mut driver = CeremonyDriver::new(mock);
        let err = driver.run(&happy_params()).await.unwrap_err();
        assert!(err.to_string().contains("verify_import_confirmation"));
        assert_eq!(driver.state(), CeremonyState::Failed);
    }

    #[tokio::test]
    async fn ciphertext_too_short_caught_before_import() {
        let mut mock = happy_path_mock();
        mock.ciphertext = vec![0u8; 30]; // < 44-byte wire prefix
        let mut driver = CeremonyDriver::new(mock);
        let err = driver.run(&happy_params()).await.unwrap_err();
        assert!(err.to_string().contains("wire-prefix"));
        assert_eq!(driver.state(), CeremonyState::Failed);
    }

    #[test]
    fn ceremony_nonce_is_fresh_each_call() {
        let n1 = generate_ceremony_nonce();
        let n2 = generate_ceremony_nonce();
        assert_ne!(
            n1, n2,
            "rng collision in 32 bytes is astronomically unlikely"
        );
    }

    #[test]
    fn mrenclave_extraction_picks_first_32_bytes_of_target_info() {
        let mut ti = [0u8; 512];
        for (i, b) in ti.iter_mut().enumerate().take(32) {
            *b = i as u8;
        }
        let mr = mrenclave_from_target_info(&ti);
        assert_eq!(mr[0], 0);
        assert_eq!(mr[31], 31);
    }
}
