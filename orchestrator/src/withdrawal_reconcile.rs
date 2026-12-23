//! GAP B withdrawal reconcile — the orchestrator half of the reserve → finalize/rollback
//! lifecycle.
//!
//! A withdrawal is RESERVED in the enclave before it is signed: the margin is debited into a
//! durable sealed `PendingWithdrawal` row and the per-escrow high-water advances over the
//! Account Sequence so the slot can never be re-signed. The row stays reserved until the
//! enclave is SHOWN, by SPV proof, one of two terminal facts:
//!   - the Payment LANDED  -> finalize (the hold becomes a permanent custody-out), or
//!   - the Payment is DEAD  -> rollback (the hold is restored to the user).
//!
//! The enclave is the arbiter of which, and of finalize-vs-stolen-slot. The orchestrator's
//! only jobs are (1) to remember which withdrawals are in flight and (2) to carry it the
//! right SPV proof. This module owns (1) — a small durable journal — and the pure decision
//! of WHICH proof to build next; the IO (querying XRPL, assembling the proof, calling the
//! enclave) lives alongside it.
//!
//! WHY A JOURNAL AND NOT A READBACK. The enclave exposes no "list pending rows" ecall, so
//! without this note a reserved withdrawal whose orchestrator process died between reserve
//! and finalize would be invisible: its margin debited, its slot blocked by the high-water,
//! and nothing driving it to a terminal state. A readback ecall is the clean mainnet
//! replacement; this journal is the bounded-window bridge the auditor's "operator reconcile"
//! ruling permits. The enclave remains the source of truth — a journal entry only tells the
//! loop where to point an SPV proof; it can never itself move money.

use crate::deposit_spv::{build_deposit_proof, ValidationBuffer};
use crate::perp_client::{rc_from_error, PerpClient};
use crate::spv_proof::{fetch_spv_bundle, SpvFetchConfig};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tracing::{info, warn};

/// One reserved-but-not-yet-reconciled withdrawal. Written at reserve+submit, removed once
/// the enclave confirms finalize or rollback.
///
/// The authoritative figures (the fp8 amount actually held, the user's balance) live in the
/// sealed enclave row; the fields here are what the orchestrator needs to FIND the matching
/// validated transaction and build a proof, plus operator diagnostics. None of them is ever
/// asserted to the enclave — every money figure the enclave uses it re-derives from the
/// proof bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingWithdrawal {
    /// escrow r-address (the Payment's `Account`).
    pub escrow: String,
    /// the reserved XRPL Account `Sequence` slot S — the unit the per-escrow high-water and
    /// every reconcile verdict is keyed on.
    pub sequence: u32,
    /// the Payment's `LastLedgerSequence` L. Once a validated ledger passes it with the slot
    /// still unconsumed, the Payment can never be included — the precondition for R-b.
    pub last_ledger_sequence: u32,
    /// drops as submitted (native XRP). Diagnostics only: the enclave re-derives fp8 from the
    /// DELIVERED amount in the proof and never trusts this number.
    pub amount_drops: u64,
    /// destination r-address (diagnostics; the enclave reads it from the proven tx).
    pub destination: String,
    /// optional DestinationTag (diagnostics).
    pub destination_tag: Option<u32>,
    /// the hash `submit_multisigned` returned — OPTIMISTIC (tes*, not validated), and a
    /// fee/`LastLedgerSequence`-bumped resubmission would carry a different one, so it is a
    /// hint for finding the tx, never the reconcile key. Absent if submission itself failed
    /// after the reserve (the sealed row still exists and must still be reconciled).
    pub submitted_hash: Option<String>,
    /// user id, for operator diagnostics.
    pub user_id: String,
    /// unix ms when the withdrawal was reserved — for staleness ordering and operator view.
    pub reserved_at_ms: u64,
    /// Follower reserve (2026-11-10): EVERY signer reserves EVERY withdrawal, so all enclaves
    /// hold the same balances. These are the
    /// signers (by `SignerConfig::name`) still owed this co-sign request; the delivery loop
    /// sends it to each, per signer strictly in Sequence order. Empty = every node has it.
    #[serde(default)]
    pub undelivered: Vec<String>,
    /// The unsigned Payment (`tx_json`) and the fp8 claim, so the request can be re-sent
    /// verbatim to a signer that missed it — before or after it landed (its signature is then
    /// useless and harmless; what matters is that its enclave reserves and settles the row).
    #[serde(default)]
    pub tx_json: Option<serde_json::Value>,
    #[serde(default)]
    pub amount_fp8: u64,
    /// This node's enclave settled the row (finalized / rolled back) but some signer is still
    /// owed the request: the entry stays for delivery only and is not reconciled again.
    #[serde(default)]
    pub settled: bool,
    /// The user's authorisation, re-sent verbatim with an owed request (scope C).
    #[serde(default)]
    pub auth: Option<crate::withdraw_auth::WithdrawAuth>,
}

/// The durable journal: the set of in-flight reserved withdrawals for this node.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Journal {
    pub entries: Vec<PendingWithdrawal>,
}

impl Journal {
    /// Load the journal, or an EMPTY one if the file simply does not exist yet.
    ///
    /// A present-but-unreadable or corrupt file is an ERROR, not an empty journal: silently
    /// starting empty would strand every in-flight withdrawal (margin debited, slot blocked)
    /// with nothing left to reconcile it. The caller must surface that rather than proceed.
    pub fn load(path: &Path) -> Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(s) => serde_json::from_str(&s).with_context(|| {
                format!("parsing withdrawal reconcile journal at {}", path.display())
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Journal::default()),
            Err(e) => Err(e).with_context(|| {
                format!("reading withdrawal reconcile journal at {}", path.display())
            }),
        }
    }

    /// Persist ATOMICALLY: write a temp sibling then rename over the target, so a crash
    /// mid-write cannot leave a half-written (and therefore unloadable) journal that would
    /// strand every row it used to hold.
    pub fn save(&self, path: &Path) -> Result<()> {
        let json = serde_json::to_string_pretty(self)
            .context("serialising withdrawal reconcile journal")?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, json.as_bytes())
            .with_context(|| format!("writing {}", tmp.display()))?;
        std::fs::rename(&tmp, path).with_context(|| {
            format!(
                "atomically renaming {} -> {}",
                tmp.display(),
                path.display()
            )
        })?;
        Ok(())
    }

    /// Insert, or replace an existing entry for the same (escrow, Sequence) slot. The slot is
    /// unique per escrow (the TEETH), so it is the natural identity of a reserved withdrawal.
    pub fn upsert(&mut self, e: PendingWithdrawal) {
        if let Some(slot) = self
            .entries
            .iter_mut()
            .find(|x| x.escrow == e.escrow && x.sequence == e.sequence)
        {
            *slot = e;
        } else {
            self.entries.push(e);
        }
    }

    /// Drop the entry for (escrow, Sequence). Returns whether one was present.
    pub fn remove(&mut self, escrow: &str, sequence: u32) -> bool {
        let before = self.entries.len();
        self.entries
            .retain(|x| !(x.escrow == escrow && x.sequence == sequence));
        self.entries.len() != before
    }

    // Test-only conveniences. Production reads the set through `JournalHandle::snapshot` and
    // mutates it through `record`/`resolve` (which call `upsert`/`remove`); these three exist
    // only to assert journal identity in the unit tests, so they are gated out of the binary.
    #[cfg(test)]
    pub fn find(&self, escrow: &str, sequence: u32) -> Option<&PendingWithdrawal> {
        self.entries
            .iter()
            .find(|x| x.escrow == escrow && x.sequence == sequence)
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// What the reconcile loop should do with a reserved withdrawal, decided PURELY from three
/// XRPL facts so the whole decision table is exhaustively unit-testable with no IO:
///   - the escrow's CURRENT validated Account `Sequence`,
///   - the CURRENT validated ledger index,
///   - the entry's reserved slot S and window L.
///
/// XRPL account sequences are strictly sequential (each transaction increments by exactly
/// one), so the escrow's current Sequence relative to S tells us unambiguously whether slot S
/// is still free or has been consumed — without trusting any single tx lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Slot S was consumed by a validated transaction (escrow.Sequence has moved past S).
    /// Build the XDEP tx-inclusion proof of the tx at S and try finalize; the enclave
    /// content-matches and, on a content MISMATCH (-69), it is the R-a stolen-slot case. The
    /// orchestrator deliberately does NOT itself decide finalize-vs-rollback — the enclave is
    /// the arbiter, so a fee-bump retry (same economic content, different hash) finalizes a
    /// paid user instead of false-rolling-back and double-crediting them.
    SlotConsumed,
    /// Slot S is still free (escrow.Sequence == S) and a validated ledger has passed L. The
    /// Payment, bound to S and L, can never be included -> R-b expired rollback (XSPV
    /// AccountRoot proof that the Sequence is still S at a ledger > L).
    Expired,
    /// Slot S is still free and the window has NOT closed (validated_idx <= L): the Payment
    /// may still land. Wait and re-check.
    Pending,
    /// escrow.Sequence < S — impossible under sequential sequencing (a reorg, the wrong
    /// escrow, or a stale read). Never guess on the money path: do nothing and surface it.
    Anomaly,
}

/// The pure reconcile decision. See [`Verdict`].
pub fn classify(
    escrow_validated_sequence: u32,
    current_validated_ledger: u32,
    entry: &PendingWithdrawal,
) -> Verdict {
    use std::cmp::Ordering::{Equal, Greater, Less};
    match escrow_validated_sequence.cmp(&entry.sequence) {
        Greater => Verdict::SlotConsumed,
        Less => Verdict::Anomaly,
        // Slot still free: dead only once a validated ledger is strictly PAST L. The strict
        // `>` matches the enclave, whose R-b refuses (-74) a proof at ledger <= L because the
        // Payment could still be included at exactly L.
        Equal => {
            if current_validated_ledger > entry.last_ledger_sequence {
                Verdict::Expired
            } else {
                Verdict::Pending
            }
        }
    }
}

// ── IO: read XRPL -> classify -> build the proof -> drive the enclave ──────────

/// The result of one reconcile pass over one journal entry. Terminal variants mean the
/// enclave confirmed a final state and the journal entry may be dropped; the others mean
/// keep it and re-check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconcileOutcome {
    /// The enclave accepted a finalize, or the row was already gone (idempotent). Terminal.
    Finalized,
    /// The enclave rolled back a stolen slot (R-a). Terminal.
    RolledBackStolen,
    /// The enclave rolled back an expired withdrawal (R-b). Terminal.
    RolledBackExpired,
    /// Not yet decidable — slot free, window still open. Keep and re-check later.
    StillPending,
    /// A terminal transition is due but could not complete THIS pass (proof not yet
    /// buildable, enclave asked to retry, transient XRPL error). Keep and re-check.
    Deferred(String),
    /// A state that must never be guessed on (Sequence behind S, an unparseable stealing tx,
    /// an unexpected enclave code). Keep and surface loudly for an operator.
    Anomaly(String),
}

impl ReconcileOutcome {
    /// Whether the journal entry should be dropped (a terminal state the enclave confirmed).
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Finalized | Self::RolledBackStolen | Self::RolledBackExpired
        )
    }
}

/// Index into the ledger's transaction array of the tx whose id equals `target_tx_id`.
///
/// The ledger is fetched in `binary: true` mode, so each entry is `{tx_blob, meta}` with no
/// hash field — we RECOMPUTE the id from the blob (the same value the ledger committed to its
/// tx tree) rather than trust a supplied one. Pure, so the lookup is unit-tested.
pub fn find_target_index(ledger_result: &Value, target_tx_id: &[u8; 32]) -> Option<usize> {
    let txs = ledger_result["ledger"]["transactions"].as_array()?;
    for (i, t) in txs.iter().enumerate() {
        let blob_hex = match t["tx_blob"].as_str() {
            Some(s) => s,
            None => continue,
        };
        let blob = match hex::decode(blob_hex) {
            Ok(b) => b,
            Err(_) => continue,
        };
        if &crate::tx_shamap::tx_id(&blob) == target_tx_id {
            return Some(i);
        }
    }
    None
}

fn decode_tx_id(hex_hash: &str) -> Option<[u8; 32]> {
    let v = hex::decode(hex_hash).ok()?;
    if v.len() != 32 {
        return None;
    }
    let mut a = [0u8; 32];
    a.copy_from_slice(&v);
    Some(a)
}

async fn xrpl_rpc(http: &reqwest::Client, url: &str, method: &str, params: Value) -> Result<Value> {
    let resp: Value = http
        .post(url)
        .json(&serde_json::json!({ "method": method, "params": [params] }))
        .send()
        .await
        .with_context(|| format!("XRPL {method} request failed"))?
        .json()
        .await
        .with_context(|| format!("XRPL {method} response parse failed"))?;
    Ok(resp)
}

/// The escrow's CURRENT validated Account Sequence.
async fn escrow_validated_sequence(http: &reqwest::Client, url: &str, escrow: &str) -> Result<u32> {
    let r = xrpl_rpc(
        http,
        url,
        "account_info",
        serde_json::json!({ "account": escrow, "ledger_index": "validated" }),
    )
    .await?;
    r["result"]["account_data"]["Sequence"]
        .as_u64()
        .map(|s| s as u32)
        .context("account_info: missing validated Sequence")
}

/// The current validated ledger index.
async fn current_validated_ledger(http: &reqwest::Client, url: &str) -> Result<u32> {
    let r = xrpl_rpc(
        http,
        url,
        "ledger",
        serde_json::json!({ "ledger_index": "validated", "transactions": false }),
    )
    .await?;
    r["result"]["ledger_index"]
        .as_u64()
        .or_else(|| r["result"]["ledger"]["ledger_index"].as_u64())
        .or_else(|| {
            r["result"]["ledger"]["ledger_index"]
                .as_str()
                .and_then(|s| s.parse().ok())
        })
        .map(|s| s as u32)
        .context("ledger(validated): missing ledger_index")
}

/// Find the validated transaction that consumed the escrow's Sequence slot `s`, if visible
/// yet. Scans the escrow's recent `account_tx` (descending). Returns (tx_hash_hex,
/// ledger_index). Within the bounded `LastLedgerSequence` window the tx is very recent, so a
/// small page suffices.
async fn find_validated_tx_at_sequence(
    http: &reqwest::Client,
    url: &str,
    escrow: &str,
    s: u32,
) -> Result<Option<(String, u32)>> {
    let r = xrpl_rpc(
        http,
        url,
        "account_tx",
        serde_json::json!({
            "account": escrow,
            "ledger_index_min": -1,
            "ledger_index_max": -1,
            "binary": false,
            "forward": false,
            "limit": 50
        }),
    )
    .await?;
    let txs = match r["result"]["transactions"].as_array() {
        Some(a) => a,
        None => return Ok(None),
    };
    for t in txs {
        if t["validated"].as_bool() != Some(true) {
            continue;
        }
        // account_tx shapes vary across rippled versions: the tx under "tx" (classic) or
        // "tx_json" (API v2); the hash and ledger index at the wrapper or inside the tx.
        let txo = if t["tx"].is_object() {
            &t["tx"]
        } else {
            &t["tx_json"]
        };
        if txo["Sequence"].as_u64() != Some(s as u64) {
            continue;
        }
        let hash = t["hash"]
            .as_str()
            .or_else(|| txo["hash"].as_str())
            .map(|x| x.to_string());
        let ledger_index = t["ledger_index"]
            .as_u64()
            .or_else(|| txo["ledger_index"].as_u64())
            .or_else(|| txo["inLedger"].as_u64());
        if let (Some(h), Some(li)) = (hash, ledger_index) {
            return Ok(Some((h, li as u32)));
        }
    }
    Ok(None)
}

/// Fetch a whole ledger (every transaction, binary+expanded) — the full set the tx-tree root
/// is a hash over, as `build_deposit_proof` requires. Returns the RPC `result` object (it
/// carries both `ledger` and `ledger_hash`).
async fn fetch_full_ledger(http: &reqwest::Client, url: &str, ledger_index: u32) -> Result<Value> {
    let r = xrpl_rpc(
        http,
        url,
        "ledger",
        serde_json::json!({
            "ledger_index": ledger_index,
            "transactions": true,
            "expand": true,
            "binary": true
        }),
    )
    .await?;
    Ok(r["result"].clone())
}

/// Whether an enclave rc from a finalize / rollback refusal is RETRYABLE — a future ledger,
/// a fresher or rebuilt proof, a UNL refresh, or enclave arming could change it — versus a
/// terminal ANOMALY an operator must look at.
///
/// FAIL-LOUD DEFAULT (auditor Ruling-1(a)): this enumerates ONLY the known-retryable codes;
/// EVERY other rc — an unmapped one, and the withdrawal parse-reject family (a validly
/// included tx at Sequence S that is not a clean native-XRP withdrawal Payment: not-a-payment,
/// partial, failed, non-native, bad-amount, missing-field) whose on-chain fact is SETTLED —
/// falls through to anomaly. An unknown terminal must alarm loudly, never retry silently
/// forever (that is the silent-strand failure in slow motion). The safe direction is a false
/// alarm (row kept, operator looks), never a false retry (a stranded, debited row).
fn rc_is_retryable(rc: i64) -> bool {
    // ecall-level transients: enclave not yet armed (no SignerList / no pinned UNL / quorum
    // floor), the R-b window not yet past L (-74), the R-b UNL freshness window (-77 before
    // pin, -81 beyond window — clears on a forward re-pin), and tx-inclusion (-87: node lag
    // or a rebuildable proof).
    const RETRYABLE_ECALL: &[i64] = &[-60, -70, -71, -74, -77, -81, -87];
    if RETRYABLE_ECALL.contains(&rc) {
        return true;
    }
    // SPV-band transients (base -200): under-quorum (-8, more validations arrive),
    // wrong-ledger-hash (-9) / bad-validation (-10) / signer-not-in-pinned-UNL (-11, UNL
    // refresh) / state-path-mismatch (-12) — all clear with more validations, a UNL refresh,
    // or a rebuilt proof from a fresher ledger. The parse-reject SPV sub-codes (-14..-22,
    // and -1..-7 producer-malformed, -13 wrong-keylet, -99 internal) are NOT here: they are
    // settled or a producer bug, so they fall through to anomaly.
    let spv = rc - crate::attested_clock::SPV_HOST_RC_BASE;
    matches!(spv, -12..=-8)
}

/// One reconcile pass over one reserved withdrawal: read XRPL, decide the verdict, build the
/// matching SPV proof, drive the enclave.
///
/// The enclave is the arbiter. For a consumed slot we TRY finalize and only fall back to the
/// stolen-slot rollback on the enclave's own content-mismatch code (-69) — so a fee-bumped
/// resubmission of the SAME economic withdrawal finalizes a paid user rather than being
/// false-rolled-back into a double credit. The orchestrator never content-matches itself.
pub async fn reconcile_one(
    entry: &PendingWithdrawal,
    perp: &PerpClient,
    http: &reqwest::Client,
    xrpl_http_url: &str,
    buffer: &Arc<Mutex<ValidationBuffer>>,
    rb_fetch: &SpvFetchConfig,
) -> ReconcileOutcome {
    let escrow_seq = match escrow_validated_sequence(http, xrpl_http_url, &entry.escrow).await {
        Ok(s) => s,
        Err(e) => return ReconcileOutcome::Deferred(format!("account_info failed: {e:#}")),
    };
    let validated_idx = match current_validated_ledger(http, xrpl_http_url).await {
        Ok(l) => l,
        Err(e) => {
            return ReconcileOutcome::Deferred(format!("validated-ledger read failed: {e:#}"))
        }
    };

    match classify(escrow_seq, validated_idx, entry) {
        Verdict::Pending => ReconcileOutcome::StillPending,
        Verdict::Anomaly => ReconcileOutcome::Anomaly(format!(
            "escrow {} validated Sequence {} is BEHIND the reserved slot {} \
             (reorg / wrong escrow / stale read) — not reconciling",
            entry.escrow, escrow_seq, entry.sequence
        )),
        Verdict::SlotConsumed => {
            reconcile_consumed_slot(
                entry,
                perp,
                http,
                xrpl_http_url,
                buffer,
                validated_idx,
                rb_fetch,
            )
            .await
        }
        Verdict::Expired => reconcile_expired(entry, perp, rb_fetch).await,
    }
}

async fn reconcile_consumed_slot(
    entry: &PendingWithdrawal,
    perp: &PerpClient,
    http: &reqwest::Client,
    url: &str,
    buffer: &Arc<Mutex<ValidationBuffer>>,
    validated_idx: u32,
    rb_fetch: &SpvFetchConfig,
) -> ReconcileOutcome {
    let (tx_hash, ledger_index) =
        match find_validated_tx_at_sequence(http, url, &entry.escrow, entry.sequence).await {
            Ok(Some(x)) => x,
            Ok(None) => {
                return ReconcileOutcome::Deferred(
                    "slot consumed but the tx at that Sequence is not yet visible in account_tx"
                        .into(),
                )
            }
            Err(e) => return ReconcileOutcome::Deferred(format!("account_tx scan failed: {e:#}")),
        };
    let target_id = match decode_tx_id(&tx_hash) {
        Some(id) => id,
        None => {
            return ReconcileOutcome::Anomaly(format!(
                "account_tx returned a non-32-byte tx hash {tx_hash}"
            ))
        }
    };
    let ledger = match fetch_full_ledger(http, url, ledger_index).await {
        Ok(l) => l,
        Err(e) => return ReconcileOutcome::Deferred(format!("ledger fetch failed: {e:#}")),
    };
    let target_index = match find_target_index(&ledger, &target_id) {
        Some(i) => i,
        None => {
            return ReconcileOutcome::Deferred(format!(
                "tx {tx_hash} not yet in fetched ledger {ledger_index} (node lag?)"
            ))
        }
    };
    let ledger_hash = match ledger["ledger_hash"].as_str() {
        Some(h) => h.to_string(),
        None => return ReconcileOutcome::Deferred("ledger result missing ledger_hash".into()),
    };
    // Lift the buffered validations out under the lock, then DROP the guard before any await
    // (std Mutex guard is not held across await).
    let validations: Option<Vec<Vec<u8>>> = {
        let guard = buffer.lock().unwrap_or_else(|p| p.into_inner());
        guard.get(&ledger_hash).filter(|v| !v.is_empty()).cloned()
    };
    let validations = match validations {
        Some(v) => v,
        // Older than the buffer can ever hold: those validations are gone for good, so wait
        // no longer — prove the ledger from a recent anchor instead.
        None if is_beyond_buffer(validated_idx, ledger_index) => {
            return reconcile_historical(
                entry,
                perp,
                http,
                url,
                buffer,
                &ledger,
                target_index,
                rb_fetch,
            )
            .await
        }
        None => {
            return ReconcileOutcome::Deferred(format!(
                "no buffered validations for ledger {ledger_hash} yet; retry while in window"
            ))
        }
    };
    let proof = match build_deposit_proof(&ledger, target_index, &validations) {
        Ok(p) => p,
        Err(e) => return ReconcileOutcome::Deferred(format!("XDEP proof build failed: {e:#}")),
    };

    match perp.withdraw_finalize(&proof.blob).await {
        Ok(_) => {
            info!(
                escrow = %entry.escrow, sequence = entry.sequence, tx = %tx_hash,
                "GAP B reconcile: withdrawal FINALIZED (SPV-proven landed)"
            );
            ReconcileOutcome::Finalized
        }
        Err(e) => {
            let msg = format!("{e:#}");
            match rc_from_error(&msg) {
                // -69: the validated tx at S is NOT our economic withdrawal -> a different tx
                // consumed the slot. Same XDEP blob, R-a rollback (the enclave alarms).
                Some(-69) => match perp.withdraw_rollback_slot_stolen(&proof.blob).await {
                    Ok(_) => {
                        warn!(
                            escrow = %entry.escrow, sequence = entry.sequence, tx = %tx_hash,
                            "GAP B reconcile: Sequence slot STOLEN by a different tx -> rolled back (R-a)"
                        );
                        ReconcileOutcome::RolledBackStolen
                    }
                    Err(e2) => ReconcileOutcome::Anomaly(format!(
                        "finalize reported content mismatch (-69) but R-a rollback was refused: {e2:#}"
                    )),
                },
                // FAIL-LOUD: known-retryable -> Deferred; everything else (parse-reject of a
                // settled tx at S, value-latch, user-gone, any unmapped terminal) -> ANOMALY.
                Some(rc) if rc_is_retryable(rc) => {
                    ReconcileOutcome::Deferred(format!("finalize refused rc={rc} (retryable): {msg}"))
                }
                Some(rc) => ReconcileOutcome::Anomaly(format!(
                    "finalize refused rc={rc} — a settled on-chain fact at Sequence {} or an \
                     unmapped terminal, not retryable: {msg}",
                    entry.sequence
                )),
                // No enclave rc parsed => the enclave was not reached (transport / HTTP) =>
                // transient, retry.
                None => ReconcileOutcome::Deferred(format!(
                    "finalize failed, no enclave rc (transport?): {msg}"
                )),
            }
        }
    }
}

/// Whether ledger `target` is too old for the validation buffer ever to hold its validations
/// (it keeps the last `VALIDATION_BUFFER_LEDGERS` ledgers it saw).
pub fn is_beyond_buffer(validated_idx: u32, target: u32) -> bool {
    validated_idx.saturating_sub(target) > crate::deposit_spv::VALIDATION_BUFFER_LEDGERS as u32
}

/// Finalize a landed withdrawal whose ledger is older than any buffered validations (a node
/// that was offline past the window; a row delivered by catch-up long after it landed). The
/// proof is anchored at a recent ledger we do hold validations for. Landed-only: a DIFFERENT tx
/// at the slot (-69) cannot be rolled back this way — the stolen-slot rollback needs that old
/// ledger's own validations — so it is reported as an anomaly for an operator.
#[allow(clippy::too_many_arguments)]
async fn reconcile_historical(
    entry: &PendingWithdrawal,
    perp: &PerpClient,
    http: &reqwest::Client,
    history_url: &str,
    buffer: &Arc<Mutex<ValidationBuffer>>,
    target_ledger: &Value,
    target_index: usize,
    rb_fetch: &SpvFetchConfig,
) -> ReconcileOutcome {
    if !rb_fetch.prefer_getproofpath {
        return ReconcileOutcome::Deferred(
            "ledger is older than the validation buffer; finalizing it needs a patched proof node \
             (PERP_WITHDRAWAL_RECONCILE_PROOF_URL)"
                .into(),
        );
    }
    let anchor = {
        let guard = buffer.lock().unwrap_or_else(|p| p.into_inner());
        guard.newest_with(rb_fetch.quorum)
    };
    let Some((anchor_hash, validations)) = anchor else {
        return ReconcileOutcome::Deferred(
            "no recent ledger with a full quorum buffered yet".into(),
        );
    };
    let src = crate::withdrawal_historical::HistoricalSources {
        history_url,
        proof_url: &rb_fetch.http_url,
    };
    let blob = match crate::withdrawal_historical::build_historical_proof(
        http,
        &src,
        &anchor_hash,
        &validations,
        target_ledger,
        target_index,
    )
    .await
    {
        Ok(b) => b,
        Err(e) => return ReconcileOutcome::Deferred(format!("XHWF proof build failed: {e:#}")),
    };
    match perp.withdraw_finalize_historical(&blob).await {
        Ok(_) => {
            info!(
                escrow = %entry.escrow, sequence = entry.sequence, anchor = %anchor_hash,
                "GAP B reconcile: withdrawal FINALIZED (historical proof)"
            );
            ReconcileOutcome::Finalized
        }
        Err(e) => {
            let msg = format!("{e:#}");
            match rc_from_error(&msg) {
                Some(-69) => ReconcileOutcome::Anomaly(format!(
                    "a DIFFERENT validated tx holds Sequence {} in an old ledger; the stolen-slot \
                     rollback needs that ledger's own validations: {msg}",
                    entry.sequence
                )),
                Some(rc) if rc_is_retryable(rc) => ReconcileOutcome::Deferred(format!(
                    "historical finalize refused rc={rc} (retryable): {msg}"
                )),
                Some(rc) => ReconcileOutcome::Anomaly(format!(
                    "historical finalize refused rc={rc}, not retryable: {msg}"
                )),
                None => ReconcileOutcome::Deferred(format!(
                    "historical finalize failed, no enclave rc (transport, or an enclave without \
                     the route?): {msg}"
                )),
            }
        }
    }
}

async fn reconcile_expired(
    entry: &PendingWithdrawal,
    perp: &PerpClient,
    rb_fetch: &SpvFetchConfig,
) -> ReconcileOutcome {
    // XSPV AccountRoot proof at a fresh validated ledger. We reach here only once the
    // validated tip has already passed L, so the ledger this lands on is past L; the enclave
    // re-checks `ledger > L` and returns -74 if a race put us on one that isn't yet — retry.
    let blob = match fetch_spv_bundle(rb_fetch).await {
        Ok(b) => b,
        Err(e) => {
            return ReconcileOutcome::Deferred(format!("R-b XSPV bundle fetch failed: {e:#}"))
        }
    };
    match perp.withdraw_rollback_expired(&blob).await {
        Ok(_) => {
            info!(
                escrow = %entry.escrow, sequence = entry.sequence,
                "GAP B reconcile: withdrawal EXPIRED unconsumed -> rolled back (R-b), margin restored"
            );
            ReconcileOutcome::RolledBackExpired
        }
        Err(e) => {
            let msg = format!("{e:#}");
            match rc_from_error(&msg) {
                // FAIL-LOUD, same partition as finalize: -74 (not yet past L) and the other
                // known-retryable codes -> Deferred; everything else -> ANOMALY. In
                // particular -73 (the margin's user record is gone) is terminal, not a quiet
                // defer (auditor Ruling-1(a)); it falls through to the anomaly arm here.
                Some(rc) if rc_is_retryable(rc) => ReconcileOutcome::Deferred(format!(
                    "R-b rollback refused rc={rc} (retryable): {msg}"
                )),
                Some(rc) => ReconcileOutcome::Anomaly(format!(
                    "R-b rollback refused rc={rc} — terminal or unmapped, not retryable: {msg}"
                )),
                None => ReconcileOutcome::Deferred(format!(
                    "R-b rollback failed, no enclave rc (transport?): {msg}"
                )),
            }
        }
    }
}

// ── shared journal handle (producer side) + the loop (consumer side) ───────────

/// A handle to the shared durable journal: the in-memory set plus where it persists. Cloned
/// into the withdrawal HTTP handler (which RECORDS a reserved withdrawal) and into the
/// reconcile loop (which RESOLVES entries the enclave confirms terminal).
#[derive(Clone)]
pub struct JournalHandle {
    journal: Arc<Mutex<Journal>>,
    path: PathBuf,
}

impl JournalHandle {
    /// Open the journal at `path`, loading any existing entries. A corrupt file is an error
    /// (see [`Journal::load`]).
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let journal = Journal::load(&path)?;
        Ok(Self {
            journal: Arc::new(Mutex::new(journal)),
            path,
        })
    }

    fn with_journal<R>(&self, f: impl FnOnce(&mut Journal) -> R) -> R {
        let mut g = self.journal.lock().unwrap_or_else(|p| p.into_inner());
        f(&mut g)
    }

    /// Record (or refresh) a reserved withdrawal and persist. Persistence is best-effort: a
    /// write failure is logged, not propagated — the in-memory set still drives reconcile for
    /// this run, and a lost file degrades liveness (a stuck row), never safety (the enclave
    /// high-water still blocks a re-sign).
    pub fn record(&self, e: PendingWithdrawal) {
        self.with_journal(|j| {
            j.upsert(e);
            if let Err(err) = j.save(&self.path) {
                warn!(error = %format!("{err:#}"),
                    "withdrawal reconcile journal: persist failed (in-memory set retained)");
            }
        });
    }

    /// A snapshot of the in-flight entries to iterate without holding the lock across awaits.
    pub fn snapshot(&self) -> Vec<PendingWithdrawal> {
        self.with_journal(|j| j.entries.clone())
    }

    /// This node's enclave settled the row. Drop the entry if every signer has the request;
    /// otherwise keep it, marked settled, for the delivery loop only.
    pub fn settle(&self, escrow: &str, sequence: u32) {
        self.with_journal(|j| {
            let keep = j
                .entries
                .iter_mut()
                .find(|x| x.escrow == escrow && x.sequence == sequence)
                .map(|e| {
                    e.settled = true;
                    !e.undelivered.is_empty()
                })
                .unwrap_or(false);
            if !keep {
                j.remove(escrow, sequence);
            }
            if let Err(err) = j.save(&self.path) {
                warn!(error = %format!("{err:#}"),
                    "withdrawal reconcile journal: persist after settle failed");
            }
        });
    }

    /// `signer` now holds the request at (escrow, sequence). Drops the entry once it is both
    /// settled here and delivered everywhere.
    pub fn delivered(&self, escrow: &str, sequence: u32, signer: &str) {
        self.with_journal(|j| {
            let mut drop = false;
            if let Some(e) = j
                .entries
                .iter_mut()
                .find(|x| x.escrow == escrow && x.sequence == sequence)
            {
                e.undelivered.retain(|s| s != signer);
                drop = e.settled && e.undelivered.is_empty();
            }
            if drop {
                j.remove(escrow, sequence);
            }
            if let Err(err) = j.save(&self.path) {
                warn!(error = %format!("{err:#}"),
                    "withdrawal reconcile journal: persist after delivery failed");
            }
        });
    }
}

/// Strict per-signer order (auditor ruling 2026-11-10): a signer that has NOT yet received an
/// earlier withdrawal must not be sent a later one, or its enclave's monotonic high-water
/// would refuse the earlier one forever (-59). True when `signer` is owed some request at a
/// Sequence other than `except_sequence`.
pub fn signer_owed_earlier(
    entries: &[PendingWithdrawal],
    signer: &str,
    except_sequence: u32,
) -> bool {
    entries
        .iter()
        .any(|e| e.sequence != except_sequence && e.undelivered.iter().any(|s| s == signer))
}

/// The next request owed to `signer`: the LOWEST Sequence it is still missing.
pub fn next_owed(entries: &[PendingWithdrawal], signer: &str) -> Option<PendingWithdrawal> {
    entries
        .iter()
        .filter(|e| e.undelivered.iter().any(|s| s == signer))
        .min_by_key(|e| e.sequence)
        .cloned()
}

/// Config for the background reconcile loop + boot sweep.
pub struct ReconcileLoopConfig {
    pub xrpl_http_url: String,
    /// Params for the R-b XSPV AccountRoot fetch (escrow + a validator quorum ledger).
    pub rb_fetch: SpvFetchConfig,
    pub interval_secs: u64,
}

impl ReconcileLoopConfig {
    /// Build from the environment, gated on `PERP_WITHDRAWAL_RECONCILE=1`. Shares the XRPL
    /// endpoint lists with the deposit/clock drivers (`XRPL_RPC_URL` / `XRPL_WS_URL`), so one
    /// node points all SPV paths at the same rippled.
    pub fn from_env(escrow: &str) -> Option<Self> {
        if std::env::var("PERP_WITHDRAWAL_RECONCILE").ok().as_deref() != Some("1") {
            return None;
        }
        Self::build(escrow)
    }

    /// The same configuration without the opt-in: in log mode the settle sweep is how a reserved
    /// withdrawal ever leaves the pending table, so it always runs there.
    pub fn build(escrow: &str) -> Option<Self> {
        let http = crate::attested_clock::split_urls(
            "XRPL_RPC_URL",
            &[
                "https://s.altnet.rippletest.net:51234",
                "https://clio.altnet.rippletest.net:51234",
                "https://testnet.xrpl-labs.com",
            ],
        );
        let ws = crate::attested_clock::split_urls(
            "XRPL_WS_URL",
            &[
                "wss://s.altnet.rippletest.net:51233",
                "wss://clio.altnet.rippletest.net:51233",
                "wss://testnet.xrpl-labs.com",
            ],
        );
        let http_url = http.first()?.clone();
        let ws_url = ws.first()?.clone();
        let quorum = std::env::var("PERP_WITHDRAWAL_RECONCILE_QUORUM")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(5); // testnet pinned-UNL floor (5-of-6); the enclave re-verifies quorum.
        let collect_secs = std::env::var("PERP_WITHDRAWAL_RECONCILE_COLLECT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(15);
        let interval_secs = std::env::var("PERP_WITHDRAWAL_RECONCILE_INTERVAL_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(10);
        // R-b rollback SPV-proves the escrow AccountRoot's Sequence (a STATE-tree inclusion).
        // A dedicated patched getProofPath node (our own xrpld 3.4.1) serves that as one tiny
        // path; PERP_WITHDRAWAL_RECONCILE_PROOF_URL points the rb_fetch at it and flips the
        // producer to getProofPath. Unset → keep the public-node ledger_data reconstruction.
        let rb_proof_url = std::env::var("PERP_WITHDRAWAL_RECONCILE_PROOF_URL").ok();
        let rb_prefer_gpp = rb_proof_url.is_some();
        let rb_http_url = rb_proof_url.unwrap_or_else(|| http_url.clone());
        Some(Self {
            xrpl_http_url: http_url.clone(),
            rb_fetch: SpvFetchConfig {
                http_url: rb_http_url,
                ws_url,
                escrow_account: escrow.to_string(),
                quorum,
                collect_secs,
                prefer_getproofpath: rb_prefer_gpp,
            },
            interval_secs,
        })
    }

    /// The single WS endpoint the R-b fetch subscribes to — so main can add it to the shared
    /// validations-collector union.
    pub fn ws_url(&self) -> &str {
        &self.rb_fetch.ws_url
    }
}

/// Counts from one sweep, for a single summary log line.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SweepSummary {
    pub finalized: usize,
    pub rolled_back: usize,
    pub pending: usize,
    pub deferred: usize,
    pub anomaly: usize,
    /// Log mode: rows whose Payment landed (the escrow Sequence slot is consumed), not settled yet.
    pub landed: usize,
    /// Log mode: rows the enclave listed in this pass.
    pub rows: usize,
    /// Log mode: the pass read the listing and the ledger and classified every row (what the cut
    /// preflight may rely on); false when it stopped early on a read failure.
    pub complete: bool,
    /// Log mode, the crossing rule (crate::log_cut): landed rows proven historically this pass, with
    /// the historical kind each takes.
    pub provable: Vec<crate::log_cut::CrossRow>,
    /// Log mode: landed and stranded rows not proven historically (or not checked), with why.
    pub not_provable: Vec<crate::log_cut::BlockedRow>,
}

/// One full pass over the journal — also the BOOT sweep (the loop runs it immediately on
/// start). Resolves (drops) every entry the enclave confirms terminal; leaves the rest.
pub async fn reconcile_sweep(
    cfg: &ReconcileLoopConfig,
    perp: &PerpClient,
    http: &reqwest::Client,
    journal: &JournalHandle,
    buffer: &Arc<Mutex<ValidationBuffer>>,
) -> SweepSummary {
    let mut summary = SweepSummary::default();
    let journal_rows = journal.snapshot();
    // Follower reserve: this node's ENCLAVE is the arbiter of what it holds in flight. Rows it
    // reserved as a CO-SIGNER were never written to this node's journal (only the node that
    // took the request writes one), so they are settled from the enclave's own listing. An
    // enclave that predates the listing returns None: journal-only, exactly as before.
    let enclave_only: Vec<PendingWithdrawal> = match perp.list_pending_withdrawals().await {
        Ok(Some(p)) => {
            enclave_rows_missing_from_journal(&p.rows, &journal_rows, &cfg.rb_fetch.escrow_account)
        }
        Ok(None) => Vec::new(),
        Err(e) => {
            warn!(error = %format!("{e:#}"), "GAP B reconcile: enclave pending listing failed — journal rows only this pass");
            Vec::new()
        }
    };
    let todo = journal_rows
        .into_iter()
        .filter(|r| !r.settled)
        .map(|r| (r, true))
        .chain(enclave_only.into_iter().map(|r| (r, false)));
    for (row, in_journal) in todo {
        let outcome =
            reconcile_one(&row, perp, http, &cfg.xrpl_http_url, buffer, &cfg.rb_fetch).await;
        match &outcome {
            ReconcileOutcome::Finalized => summary.finalized += 1,
            ReconcileOutcome::RolledBackStolen | ReconcileOutcome::RolledBackExpired => {
                summary.rolled_back += 1
            }
            ReconcileOutcome::StillPending => summary.pending += 1,
            ReconcileOutcome::Deferred(reason) => {
                summary.deferred += 1;
                info!(escrow = %row.escrow, sequence = row.sequence, reason = %reason,
                    "GAP B reconcile: deferred");
            }
            ReconcileOutcome::Anomaly(reason) => {
                summary.anomaly += 1;
                warn!(escrow = %row.escrow, sequence = row.sequence, reason = %reason,
                    "GAP B reconcile: ANOMALY (left in journal for an operator)");
            }
        }
        if outcome.is_terminal() && in_journal {
            // Settled HERE; kept only if some signer is still owed the request.
            journal.settle(&row.escrow, row.sequence);
        }
    }
    summary
}

/// Enclave rows this node holds that its journal does not know (a co-signer's rows), as
/// reconcile entries. Only S and L drive the reconcile; the rest is diagnostics, and the
/// enclave re-derives every figure it acts on from the proof.
pub fn enclave_rows_missing_from_journal(
    rows: &[crate::perp_client::EnclavePendingRow],
    journal: &[PendingWithdrawal],
    escrow: &str,
) -> Vec<PendingWithdrawal> {
    rows.iter()
        .filter(|r| {
            !journal
                .iter()
                .any(|j| j.escrow == escrow && j.sequence == r.sequence && !j.settled)
        })
        .map(|r| PendingWithdrawal {
            escrow: escrow.to_string(),
            sequence: r.sequence,
            last_ledger_sequence: r.last_ledger_sequence,
            amount_drops: r.amount_drops,
            destination: r.destination_hex.clone(),
            destination_tag: r.destination_tag,
            user_id: r.user_id.clone(),
            ..Default::default()
        })
        .collect()
}

/// The long-running reconcile loop: a boot sweep immediately, then one sweep per interval.
pub async fn run_withdrawal_reconcile(
    cfg: ReconcileLoopConfig,
    perp: PerpClient,
    journal: JournalHandle,
    buffer: Arc<Mutex<ValidationBuffer>>,
) {
    let http = reqwest::Client::new();
    let period = std::time::Duration::from_secs(cfg.interval_secs.max(1));
    info!(
        interval_secs = cfg.interval_secs,
        "withdrawal-reconcile loop started (boot sweep first)"
    );
    loop {
        let s = reconcile_sweep(&cfg, &perp, &http, &journal, &buffer).await;
        if s != SweepSummary::default() {
            info!(
                finalized = s.finalized,
                rolled_back = s.rolled_back,
                pending = s.pending,
                deferred = s.deferred,
                anomaly = s.anomaly,
                "GAP B reconcile sweep complete"
            );
        }
        tokio::time::sleep(period).await;
    }
}

// ── #225 log mode: the same proofs, carried as E6 WITHDRAW_SETTLE entries ─────────────────────

/// Under the log the escrow Sequence S of a new withdrawal sits above every reserved slot
/// (crate::log_withdraw::next_sequence), so a row's S can legitimately be ahead of the escrow's
/// validated Sequence while an earlier slot is in flight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogVerdict {
    /// S was consumed: prove the tx at S (finalize; the enclave answers R-a if it is another tx)
    Consumed,
    /// S is the escrow's next Sequence and a validated ledger passed L: R-b
    Expired,
    /// not decidable yet (window open, or an earlier slot is still in flight)
    Pending,
    /// S is ahead of the escrow's Sequence and L has passed: the Payment can never land (the
    /// account must reach S first, and L is behind the validated ledger). The same R-b proof
    /// settles it: the enclave refunds EVERY row at or above the proven Sequence whose L is behind
    /// the proven ledger (perp_pending_refund_expired), not only the row at the Sequence — so a
    /// stranded row is refunded even while the slot below it is still live.
    Stranded,
}

pub fn classify_log(escrow_seq: u32, validated: u32, s: u32, l: u32) -> LogVerdict {
    use std::cmp::Ordering::{Equal, Greater, Less};
    match escrow_seq.cmp(&s) {
        Greater => LogVerdict::Consumed,
        Equal if validated > l => LogVerdict::Expired,
        Equal => LogVerdict::Pending,
        Less if validated > l => LogVerdict::Stranded,
        Less => LogVerdict::Pending,
    }
}

/// Which E6 kind proves a consumed slot: the historical one once the pool says the ordinary
/// finalize was refused below the pin, or once the ledger is older than any buffered validations.
pub fn consumed_kind(
    wants_historical: bool,
    have_validations: bool,
    beyond_buffer: bool,
) -> Option<u8> {
    if wants_historical || (!have_validations && beyond_buffer) {
        Some(crate::log_entry::WD_FINALIZE_HISTORICAL)
    } else if have_validations {
        Some(crate::log_entry::WD_FINALIZE)
    } else {
        None
    }
}

/// What the tx that consumed S says, read from the bytes that go into the proof: its metadata
/// TransactionResult and the Payment's content (native Amount in drops, Destination, tag).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotTx {
    pub result: Option<u8>,
    pub amount_drops: Option<u64>,
    pub destination: Option<[u8; 20]>,
    pub destination_tag: Option<u32>,
}

/// The metadata's sfTransactionResult (UInt8, type 16 field 3: field id `03 10`). Canonical field
/// order puts it last in a transaction's metadata (after sfAffectedNodes, type 15), so it is the
/// final three bytes. `None` when the bytes do not end that way: the producer then falls back to
/// the finalize kind and the enclave, which reads the field itself, decides.
pub fn meta_tx_result(meta: &[u8]) -> Option<u8> {
    match meta {
        [.., 0x03, 0x10, r] => Some(*r),
        _ => None,
    }
}

/// The Payment fields R-f compares with the row. They are all of types below sfSigners /
/// sfMemos (types 14/15), so the walk stops at the first field it does not model.
pub fn slot_tx(tx_blob: &[u8], meta: &[u8]) -> SlotTx {
    let mut out = SlotTx {
        result: meta_tx_result(meta),
        amount_drops: None,
        destination: None,
        destination_tag: None,
    };
    let mut pos = 0;
    while let Some((tc, fc, _, vs, next)) = crate::spv_proof::st_next(tx_blob, pos) {
        let v = &tx_blob[vs..next];
        match (tc, fc) {
            // sfAmount: native only (top bit clear, positive bit set)
            (6, 1) if v.len() == 8 && v[0] & 0xC0 == 0x40 => {
                let mut b = [0u8; 8];
                b.copy_from_slice(v);
                out.amount_drops = Some(u64::from_be_bytes(b) & 0x3FFF_FFFF_FFFF_FFFF);
            }
            (8, 3) if v.len() == 20 => {
                let mut d = [0u8; 20];
                d.copy_from_slice(v);
                out.destination = Some(d);
            }
            (2, 14) if v.len() == 4 => {
                out.destination_tag = Some(u32::from_be_bytes([v[0], v[1], v[2], v[3]]));
            }
            _ => {}
        }
        pos = next;
    }
    out
}

/// The same content the enclave matches a row on (perp_withdraw_spv.cpp same_content): amount,
/// destination, and the tag's presence and value.
pub fn slot_tx_matches_row(tx: &SlotTx, entry: &PendingWithdrawal) -> bool {
    let dest = hex::decode(entry.destination.trim_start_matches("0x")).ok();
    tx.amount_drops == Some(entry.amount_drops)
        && tx.destination.is_some()
        && dest.as_deref() == tx.destination.as_ref().map(|d| &d[..])
        && tx.destination_tag == entry.destination_tag
}

/// What to propose for a consumed slot, from the result of the tx at S.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsumedSettle {
    /// tes (or a result the producer could not read): finalize / historical, as before; the
    /// enclave turns a different tx at S into R-a, and a failed one into R-f (settle_verdict)
    Finalize,
    /// the row's own Payment, included with a tec result: R-f, kind 5
    FailedLanding,
    /// nothing applies: a different tx failed at S, or a result outside tes/tec
    NoKind(&'static str),
}

/// tes and tec are the only results a validated ledger includes; tec is 100..=199.
pub fn consumed_settle(result: Option<u8>, content_matches: bool) -> ConsumedSettle {
    match result {
        None | Some(0) => ConsumedSettle::Finalize,
        Some(100..=199) if content_matches => ConsumedSettle::FailedLanding,
        Some(100..=199) => ConsumedSettle::NoKind(
            "a different transaction was included at S and failed; no settle kind applies",
        ),
        Some(_) => {
            ConsumedSettle::NoKind("the tx at S carries a result that is neither tes nor tec")
        }
    }
}

/// [`consumed_settle`] under the kind-5 gate (`--log-wd-kind5`): with kind 5 off, the row's own failed
/// Payment is proposed as a finalize, exactly as before R-f existed (the enclave refuses it as not
/// succeeded, the row backs off and waits for an operator). Never kind 5 from a node whose gate is off.
pub fn consumed_settle_gated(
    result: Option<u8>,
    content_matches: bool,
    kind5: bool,
) -> ConsumedSettle {
    match consumed_settle(result, content_matches) {
        ConsumedSettle::FailedLanding if !kind5 => ConsumedSettle::Finalize,
        c => c,
    }
}

/// How the row's own failed Payment (R-f) is proven this pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailedLandingProof {
    /// kind 5: the Payment's own ledger, with that ledger's buffered validations (XDEP)
    Direct,
    /// kind 6: a quorum over a recent anchor ledger, linked down to the Payment's ledger (XHWF, the
    /// bundle kind 2 uses)
    Historical,
    /// neither applies yet: the row stays pending and the next pass tries again
    Defer(String),
}

/// Kind 5 while the Payment's own ledger has buffered validations and the enclave has not refused
/// it as below the pin; otherwise kind 6 when it is on cluster-wide (`kind6_blocker` is `None`),
/// else a deferral that names why.
pub fn failed_landing_proof(
    have_validations: bool,
    wants_historical: bool,
    kind6_blocker: Option<&str>,
    ledger_hash: &str,
) -> FailedLandingProof {
    if have_validations && !wants_historical {
        return FailedLandingProof::Direct;
    }
    match kind6_blocker {
        None => FailedLandingProof::Historical,
        Some(why) => FailedLandingProof::Defer(format!(
            "R-f: {} for ledger {ledger_hash}; R-f historical (kind 6) not enabled cluster-wide: {why}",
            if wants_historical {
                "the Payment's ledger is below the pin"
            } else {
                "no buffered validations"
            }
        )),
    }
}

/// The XHWF bundle for the tx at `target_index` of `ledger`, anchored at the newest buffered ledger
/// with a full quorum (kinds 2 and 6).
async fn historical_blob(
    http: &reqwest::Client,
    url: &str,
    buffer: &Arc<Mutex<ValidationBuffer>>,
    rb_fetch: &SpvFetchConfig,
    ledger: &Value,
    target_index: usize,
) -> std::result::Result<Vec<u8>, String> {
    if !rb_fetch.prefer_getproofpath {
        return Err("the historical proof needs a patched proof node \
                    (PERP_WITHDRAWAL_RECONCILE_PROOF_URL)"
            .into());
    }
    let (anchor_hash, anchor_validations) = {
        let guard = buffer.lock().unwrap_or_else(|p| p.into_inner());
        guard.newest_with(rb_fetch.quorum)
    }
    .ok_or("no recent ledger with a full quorum buffered yet")?;
    let src = crate::withdrawal_historical::HistoricalSources {
        history_url: url,
        proof_url: &rb_fetch.http_url,
    };
    crate::withdrawal_historical::build_historical_proof(
        http,
        &src,
        &anchor_hash,
        &anchor_validations,
        ledger,
        target_index,
    )
    .await
    .map_err(|e| format!("XHWF proof build failed: {e:#}"))
}

/// The historical settle kind the tx at S takes after a cut (the NEW side has none of this host's
/// buffered validations): the row's own Payment with tes → kind 2, with tec → kind 6. Anything else
/// (an unreadable result, a different tx at S, a result outside tes/tec) has no historical form.
pub fn historical_kind(
    result: Option<u8>,
    content_matches: bool,
) -> std::result::Result<u8, String> {
    match (result, content_matches) {
        (None, _) => Err("the tx result at S is unreadable".into()),
        (Some(_), false) => {
            Err("the tx at S is not the row's own Payment (no historical form)".into())
        }
        (Some(0), true) => Ok(crate::log_entry::WD_FINALIZE_HISTORICAL),
        (Some(100..=199), true) => Ok(crate::log_entry::WD_ROLLBACK_FAILED_HISTORICAL),
        (Some(r), true) => Err(format!(
            "the tx at S carries result {r}, neither tes nor tec"
        )),
    }
}

/// The tx that consumed S, located in its validated ledger.
struct Located {
    tx_hash: String,
    ledger_index: u32,
    ledger: Value,
    target_index: usize,
    ledger_hash: String,
    validations: Option<Vec<Vec<u8>>>,
    slot: SlotTx,
    matches: bool,
}

/// Find the tx at S (account_tx), fetch its ledger and read its result and content.
async fn locate_consumed(
    entry: &PendingWithdrawal,
    http: &reqwest::Client,
    url: &str,
    buffer: &Arc<Mutex<ValidationBuffer>>,
) -> std::result::Result<Located, String> {
    let (tx_hash, ledger_index) =
        find_validated_tx_at_sequence(http, url, &entry.escrow, entry.sequence)
            .await
            .map_err(|e| format!("account_tx scan failed: {e:#}"))?
            .ok_or("slot consumed but the tx at that Sequence is not yet visible in account_tx")?;
    let target_id = decode_tx_id(&tx_hash).ok_or(format!(
        "account_tx returned a non-32-byte tx hash {tx_hash}"
    ))?;
    let ledger = fetch_full_ledger(http, url, ledger_index)
        .await
        .map_err(|e| format!("ledger fetch failed: {e:#}"))?;
    let target_index = find_target_index(&ledger, &target_id).ok_or(format!(
        "tx {tx_hash} not yet in fetched ledger {ledger_index}"
    ))?;
    let ledger_hash = ledger["ledger_hash"]
        .as_str()
        .ok_or("ledger result missing ledger_hash")?
        .to_string();
    let validations: Option<Vec<Vec<u8>>> = {
        let guard = buffer.lock().unwrap_or_else(|p| p.into_inner());
        guard.get(&ledger_hash).filter(|v| !v.is_empty()).cloned()
    };
    let slot = {
        let t = &ledger["ledger"]["transactions"][target_index];
        let tx_blob = t["tx_blob"].as_str().and_then(|h| hex::decode(h).ok());
        let meta = t["meta"].as_str().and_then(|h| hex::decode(h).ok());
        match (tx_blob, meta) {
            (Some(b), Some(m)) => slot_tx(&b, &m),
            _ => {
                return Err(format!(
                    "tx {tx_hash}: tx_blob/meta missing in ledger {ledger_index}"
                ))
            }
        }
    };
    let matches = slot_tx_matches_row(&slot, entry);
    Ok(Located {
        tx_hash,
        ledger_index,
        ledger,
        target_index,
        ledger_hash,
        validations,
        slot,
        matches,
    })
}

/// Whether the located row crosses a cut: the historical kind it takes, proven by building its
/// historical (XHWF) proof now (`built` is this pass's settle proof; one of that kind is reused).
async fn crossing_of(
    loc: &Located,
    built: &std::result::Result<(u8, Vec<u8>), String>,
    http: &reqwest::Client,
    url: &str,
    buffer: &Arc<Mutex<ValidationBuffer>>,
    rb_fetch: &SpvFetchConfig,
) -> std::result::Result<u8, String> {
    let k = historical_kind(loc.slot.result, loc.matches)?;
    if matches!(built, Ok((kind, _)) if *kind == k) {
        return Ok(k);
    }
    historical_blob(http, url, buffer, rb_fetch, &loc.ledger, loc.target_index)
        .await
        .map(|_| k)
}

/// The proof of the tx that consumed S (located by [`locate_consumed`]), as (kind, blob). `Err` =
/// not buildable this pass. `kind6_blocker` is `None` when kind 6 is on cluster-wide
/// (`SettlePool::kind6_blocker`).
#[allow(clippy::too_many_arguments)]
async fn consumed_slot_proof(
    entry: &PendingWithdrawal,
    loc: &Located,
    http: &reqwest::Client,
    url: &str,
    buffer: &Arc<Mutex<ValidationBuffer>>,
    validated_idx: u32,
    rb_fetch: &SpvFetchConfig,
    wants_historical: bool,
    kind5: bool,
    kind6_blocker: Option<String>,
) -> std::result::Result<(u8, Vec<u8>), String> {
    let Located {
        tx_hash,
        ledger_index,
        ledger,
        target_index,
        ledger_hash,
        validations,
        slot,
        matches,
    } = loc;
    let (ledger_index, target_index, matches) = (*ledger_index, *target_index, *matches);
    let validations = validations.clone();
    let settle = consumed_settle_gated(slot.result, matches, kind5);
    if !kind5 && consumed_settle(slot.result, matches) == ConsumedSettle::FailedLanding {
        warn!(
            sequence = entry.sequence,
            tx = %tx_hash,
            "log withdrawal sweep: the row's Payment was included and failed (tec); kind 5 (R-f) is \
             off on this node (--log-wd-kind5), so it is proposed as a finalize as before R-f: the \
             enclave refuses it and the row needs an operator until kind 5 is enabled"
        );
    }
    match settle {
        ConsumedSettle::Finalize => {}
        ConsumedSettle::FailedLanding => {
            // the row's Payment was included and failed. With that ledger's own validations: the
            // finalize transport, kind 5. Without them (an orchestrator restart emptied the buffer,
            // or the ledger is below the pin): the historical transport, kind 6, when every member
            // can settle it; until then the row stays pending and is tried again next pass.
            match failed_landing_proof(
                validations.is_some(),
                wants_historical,
                kind6_blocker.as_deref(),
                ledger_hash,
            ) {
                FailedLandingProof::Direct => {
                    let validations = validations.unwrap_or_default();
                    let proof = build_deposit_proof(ledger, target_index, &validations)
                        .map_err(|e| format!("XDEP proof build failed: {e:#}"))?;
                    return Ok((crate::log_entry::WD_ROLLBACK_FAILED, proof.blob));
                }
                FailedLandingProof::Historical => {
                    let blob =
                        historical_blob(http, url, buffer, rb_fetch, ledger, target_index).await?;
                    return Ok((crate::log_entry::WD_ROLLBACK_FAILED_HISTORICAL, blob));
                }
                FailedLandingProof::Defer(why) => return Err(why),
            }
        }
        ConsumedSettle::NoKind(why) => {
            tracing::error!(
                sequence = entry.sequence,
                tx = %tx_hash,
                result = ?slot.result,
                "log withdrawal sweep: {why}; the row needs an operator"
            );
            return Err(why.to_string());
        }
    }
    let kind = consumed_kind(
        wants_historical,
        validations.is_some(),
        is_beyond_buffer(validated_idx, ledger_index),
    )
    .ok_or(format!(
        "no buffered validations for ledger {ledger_hash} yet"
    ))?;
    if kind == crate::log_entry::WD_FINALIZE_HISTORICAL {
        let blob = historical_blob(http, url, buffer, rb_fetch, ledger, target_index).await?;
        return Ok((kind, blob));
    }
    let validations = validations.unwrap_or_default();
    let proof = build_deposit_proof(ledger, target_index, &validations)
        .map_err(|e| format!("XDEP proof build failed: {e:#}"))?;
    Ok((kind, proof.blob))
}

/// The ledger an `XSPV` R-b proof is at: magic 4 | version 1 | header_len u16 | header, whose first
/// field is the ledger sequence, big-endian (spv_proof::build_xspv_blob; the enclave's header_seq,
/// perp_withdraw_spv.cpp:7).
pub fn xspv_ledger_seq(blob: &[u8]) -> Option<u32> {
    if blob.get(..4)? != crate::spv_proof::XSPV_MAGIC {
        return None;
    }
    let b = blob.get(7..11)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// The high-water trigger's condition (enclave feat/225-wd-gaps: after a verified, fresh R-b with no
/// pending row at S >= P, high_water := P - 1). It is due when the enclave's high-water is at or above
/// the escrow's next Sequence P (so a new withdrawal would be reserved above a slot that can never be
/// consumed) and no pending row is at or above P (a live row there keeps the high-water where it is).
pub fn hw_trigger_due(high_water: u32, escrow_seq: u32, rows: &[u32]) -> bool {
    high_water >= escrow_seq && !rows.iter().any(|s| *s >= escrow_seq)
}

/// A trigger proof below the log's R-c watermark would apply as a no-op (the enclave runs the rule
/// only at or above it): it is not proposed.
pub fn rb_is_fresh(proof_ledger: u32, watermark: u64) -> bool {
    u64::from(proof_ledger) >= watermark
}

/// The log's R-c watermark (`GET /v1/perp/log/trust` → proven_ledger).
#[async_trait::async_trait]
pub trait LogWatermark: Send + Sync {
    async fn proven_ledger(&self) -> Result<u64>;
}

#[async_trait::async_trait]
impl LogWatermark for crate::log_client::LogClient {
    async fn proven_ledger(&self) -> Result<u64> {
        self.trust()
            .await
            .map_err(|e| anyhow::anyhow!("reading the log trust section: {e}"))?
            .map(|s| s.proven_ledger)
            .context("the log trust section is not seeded")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TriggerOutcome {
    NotDue,
    /// one in flight, or within the rate limit
    Waiting,
    /// the fresh proof's ledger is below the watermark: not proposed
    Stale {
        proof: u32,
        watermark: u64,
    },
    Proposed {
        sequence: u32,
        ledger: u32,
    },
    Failed(String),
}

/// The high-water trigger: when [`hw_trigger_due`], pool an R-b (kind 4) with a FRESH AccountRoot
/// proof, at most one in flight and one per `log_withdraw::TRIGGER_EVERY`. The leader carries it as
/// E6 like any other settle; the enclave answers OK when it moved the high-water.
pub async fn hw_trigger<F, FF, W>(
    pool: &crate::log_withdraw::SharedSettlePool,
    high_water: u32,
    escrow_seq: u32,
    rows: &[u32],
    fetch: F,
    watermark: &W,
    now: std::time::Instant,
) -> TriggerOutcome
where
    F: FnOnce() -> FF,
    FF: std::future::Future<Output = Result<Vec<u8>>>,
    W: LogWatermark + ?Sized,
{
    if !hw_trigger_due(high_water, escrow_seq, rows) {
        return TriggerOutcome::NotDue;
    }
    if !pool
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .trigger_ready(now)
    {
        return TriggerOutcome::Waiting;
    }
    let blob = match fetch().await {
        Ok(b) => b,
        Err(e) => return TriggerOutcome::Failed(format!("R-b XSPV bundle fetch failed: {e:#}")),
    };
    let Some(ledger) = xspv_ledger_seq(&blob) else {
        return TriggerOutcome::Failed("the R-b proof is not an XSPV bundle".into());
    };
    let wm = match watermark.proven_ledger().await {
        Ok(w) => w,
        Err(e) => return TriggerOutcome::Failed(format!("{e:#}")),
    };
    if !rb_is_fresh(ledger, wm) {
        return TriggerOutcome::Stale {
            proof: ledger,
            watermark: wm,
        };
    }
    let o = pool
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .offer_trigger(escrow_seq, blob, now);
    match o {
        crate::log_withdraw::SettleOffered::New | crate::log_withdraw::SettleOffered::Replaced => {
            TriggerOutcome::Proposed {
                sequence: escrow_seq,
                ledger,
            }
        }
        _ => TriggerOutcome::Waiting,
    }
}

/// One pass in log mode, on EVERY member: the enclave's own rows (the replicated E5 reserves) are the
/// work list; each decidable row gets a fresh SPV proof in the settle pool, which the producing
/// leader carries as E6. Nothing here calls a settle ecall (they are refused under the log). A row
/// stays listed until an E6 settles it, so every pass re-offers its proof: nothing is dropped for good.
///
/// With `check_crossing` (the producer is quiesced: an upgrade cut may be taken), each landed row is
/// also checked against the cut's crossing rule (crate::log_cut): its historical proof is built, and
/// the row goes to `summary.provable` with its historical kind or to `summary.not_provable` with why.
/// Without it every landed and stranded row is reported as not checked.
pub async fn reconcile_sweep_log(
    cfg: &ReconcileLoopConfig,
    perp: &PerpClient,
    http: &reqwest::Client,
    pool: &crate::log_withdraw::SharedSettlePool,
    buffer: &Arc<Mutex<ValidationBuffer>>,
    watermark: &dyn LogWatermark,
    check_crossing: bool,
) -> SweepSummary {
    let not_checked = |s: u32| crate::log_cut::BlockedRow {
        sequence: s,
        reason: "not checked: the producer was not quiesced at the last sweep".into(),
    };
    let mut summary = SweepSummary::default();
    let (rows, high_water) = match perp.list_pending_withdrawals().await {
        Ok(Some(p)) => (p.rows, p.high_water),
        Ok(None) => {
            warn!("log withdrawal sweep: the enclave has no pending-withdrawal listing");
            return summary;
        }
        Err(e) => {
            warn!(error = %format!("{e:#}"), "log withdrawal sweep: pending listing failed");
            return summary;
        }
    };
    let seqs: Vec<u32> = rows.iter().map(|r| r.sequence).collect();
    pool.lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain_rows(&seqs);
    summary.rows = rows.len();
    if rows.is_empty() && high_water == 0 {
        summary.complete = true;
        return summary;
    }
    let escrow = cfg.rb_fetch.escrow_account.clone();
    let url = &cfg.xrpl_http_url;
    let (escrow_seq, validated) = match (
        escrow_validated_sequence(http, url, &escrow).await,
        current_validated_ledger(http, url).await,
    ) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) => {
            warn!(error = %format!("{e:#}"), "log withdrawal sweep: XRPL read failed");
            return summary;
        }
    };
    for entry in enclave_rows_missing_from_journal(&rows, &[], &escrow) {
        let s = entry.sequence;
        let built = match classify_log(escrow_seq, validated, s, entry.last_ledger_sequence) {
            LogVerdict::Pending => {
                summary.pending += 1;
                continue;
            }
            LogVerdict::Stranded => {
                warn!(
                    sequence = s,
                    escrow_sequence = escrow_seq,
                    "log withdrawal sweep: the Payment at S can no longer land (L passed, the escrow \
                     never reached S); proving the escrow Sequence so the row is refunded"
                );
                fetch_spv_bundle(&cfg.rb_fetch)
                    .await
                    .map(|b| (crate::log_entry::WD_ROLLBACK_EXPIRED, b))
                    .map_err(|e| format!("R-b XSPV bundle fetch failed: {e:#}"))
            }
            LogVerdict::Consumed => {
                summary.landed += 1;
                let (historical, kind5, kind6_blocker) = {
                    let p = pool.lock().unwrap_or_else(|e| e.into_inner());
                    let now = std::time::Instant::now();
                    (p.wants_historical(s), p.kind5(), p.kind6_blocker(now))
                };
                match locate_consumed(&entry, http, url, buffer).await {
                    Err(why) => {
                        summary.not_provable.push(if check_crossing {
                            crate::log_cut::BlockedRow {
                                sequence: s,
                                reason: format!("not provable from the ledger: {why}"),
                            }
                        } else {
                            not_checked(s)
                        });
                        Err(why)
                    }
                    Ok(loc) => {
                        let built = consumed_slot_proof(
                            &entry,
                            &loc,
                            http,
                            url,
                            buffer,
                            validated,
                            &cfg.rb_fetch,
                            historical,
                            kind5,
                            kind6_blocker,
                        )
                        .await;
                        if check_crossing {
                            match crossing_of(&loc, &built, http, url, buffer, &cfg.rb_fetch).await
                            {
                                Ok(kind) => summary
                                    .provable
                                    .push(crate::log_cut::CrossRow { sequence: s, kind }),
                                Err(why) => summary.not_provable.push(crate::log_cut::BlockedRow {
                                    sequence: s,
                                    reason: format!("not provable historically: {why}"),
                                }),
                            }
                        } else {
                            summary.not_provable.push(not_checked(s));
                        }
                        built
                    }
                }
            }
            LogVerdict::Expired => fetch_spv_bundle(&cfg.rb_fetch)
                .await
                .map(|b| (crate::log_entry::WD_ROLLBACK_EXPIRED, b))
                .map_err(|e| format!("R-b XSPV bundle fetch failed: {e:#}")),
        };
        match built {
            Ok((kind, blob)) => {
                let o = pool.lock().unwrap_or_else(|e| e.into_inner()).offer(
                    s,
                    kind,
                    blob,
                    std::time::Instant::now(),
                );
                match o {
                    crate::log_withdraw::SettleOffered::New => info!(
                        sequence = s,
                        kind, "log withdrawal sweep: settle proof pooled for the log"
                    ),
                    crate::log_withdraw::SettleOffered::Full => {
                        warn!(
                            sequence = s,
                            "log withdrawal sweep: the settle pool is full"
                        )
                    }
                    _ => {}
                }
            }
            Err(reason) => {
                summary.deferred += 1;
                info!(sequence = s, reason = %reason, "log withdrawal sweep: deferred");
            }
        }
    }
    summary.complete = true;
    let t = hw_trigger(
        pool,
        high_water,
        escrow_seq,
        &seqs,
        || fetch_spv_bundle(&cfg.rb_fetch),
        watermark,
        std::time::Instant::now(),
    )
    .await;
    match t {
        TriggerOutcome::Proposed { sequence, ledger } => info!(
            sequence,
            ledger,
            high_water,
            "log withdrawal sweep: high-water above the escrow Sequence with no row there; R-b pooled"
        ),
        TriggerOutcome::Stale { proof, watermark } => warn!(
            proof,
            watermark,
            "log withdrawal sweep: the trigger's R-b proof is below the R-c watermark; not proposed"
        ),
        TriggerOutcome::Failed(why) => warn!(reason = %why, "log withdrawal sweep: trigger deferred"),
        TriggerOutcome::NotDue | TriggerOutcome::Waiting => {}
    }
    summary
}

/// The log-mode loop: a sweep at start, then one per interval.
pub async fn run_withdrawal_reconcile_log(
    cfg: ReconcileLoopConfig,
    perp: PerpClient,
    pool: crate::log_withdraw::SharedSettlePool,
    buffer: Arc<Mutex<ValidationBuffer>>,
    watermark: crate::log_client::LogClient,
    health: Arc<crate::log_node::LogHealth>,
) {
    let http = reqwest::Client::new();
    let period = std::time::Duration::from_secs(cfg.interval_secs.max(1));
    info!(
        interval_secs = cfg.interval_secs,
        "log withdrawal sweep started (E6 settle proofs for the replicated log)"
    );
    loop {
        let check = health.is_quiesced();
        let s = reconcile_sweep_log(&cfg, &perp, &http, &pool, &buffer, &watermark, check).await;
        if s.complete {
            let kind6_flag = pool.lock().unwrap_or_else(|e| e.into_inner()).flag();
            health.record_withdrawal_sweep(
                s.rows as u64,
                s.landed as u64,
                s.anomaly as u64,
                crate::log_node::SweepCrossing {
                    provable: s.provable.clone(),
                    not_provable: s.not_provable.clone(),
                    kind6_flag,
                },
            );
        }
        if s.pending + s.deferred + s.anomaly > 0 {
            info!(
                pending = s.pending,
                deferred = s.deferred,
                anomaly = s.anomaly,
                "log withdrawal sweep complete"
            );
        }
        tokio::time::sleep(period).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn historical_path_starts_exactly_where_the_buffer_ends() {
        let n = crate::deposit_spv::VALIDATION_BUFFER_LEDGERS as u32;
        assert!(
            !is_beyond_buffer(1000, 1000),
            "the current ledger is in reach"
        );
        assert!(
            !is_beyond_buffer(1000 + n, 1000),
            "exactly the buffer's depth is still in reach"
        );
        assert!(
            is_beyond_buffer(1000 + n + 1, 1000),
            "one older can never be buffered"
        );
        assert!(
            !is_beyond_buffer(5, 10),
            "a target ahead of the read is not historical"
        );
    }

    #[test]
    fn the_anchor_is_the_newest_ledger_with_a_full_quorum() {
        let mut b = ValidationBuffer::new();
        for _ in 0..5 {
            b.insert("A", vec![1]);
        }
        for _ in 0..5 {
            b.insert("B", vec![2]);
        }
        b.insert("C", vec![3]); // newest, still collecting
        let (h, v) = b.newest_with(5).expect("an anchor");
        assert_eq!(h, "B", "newest with >= quorum, not the newest overall");
        assert_eq!(v.len(), 5);
        assert!(b.newest_with(6).is_none(), "no ledger reached 6");
    }

    fn entry(sequence: u32, last_ledger_sequence: u32) -> PendingWithdrawal {
        PendingWithdrawal {
            escrow: "rEscrowAccountForTesting000000000".to_string(),
            sequence,
            last_ledger_sequence,
            amount_drops: 1_000_000,
            destination: "rDestinationForTesting0000000000".to_string(),
            destination_tag: Some(42),
            submitted_hash: Some("ABCD".to_string()),
            user_id: "user-1".to_string(),
            reserved_at_ms: 1_700_000_000_000,
            ..Default::default()
        }
    }

    // ── classify: exhaustive decision table ────────────────────────────────

    // ── the high-water trigger ──

    struct Wm(u64);
    #[async_trait::async_trait]
    impl LogWatermark for Wm {
        async fn proven_ledger(&self) -> Result<u64> {
            Ok(self.0)
        }
    }

    /// An XSPV bundle at `ledger`, built by the real builder (the header's first field is the seq).
    fn rb_proof(ledger: u32) -> Vec<u8> {
        let mut h = [0x55u8; crate::spv_proof::HEADER_LEN];
        h[..4].copy_from_slice(&ledger.to_be_bytes());
        crate::spv_proof::build_xspv_blob(&h, &[], &[]).unwrap()
    }

    fn fetch_counting(
        n: &std::sync::atomic::AtomicU32,
        ledger: u32,
    ) -> impl FnOnce() -> std::future::Ready<Result<Vec<u8>>> + '_ {
        move || {
            n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::future::ready(Ok(rb_proof(ledger)))
        }
    }

    #[test]
    fn the_rb_proofs_ledger_is_read_from_the_xspv_header() {
        assert_eq!(xspv_ledger_seq(&rb_proof(0x0102_0304)), Some(0x0102_0304));
        assert_eq!(
            xspv_ledger_seq(b"XDEP\x01\x00\x76\x00\x00\x00\x01"),
            None,
            "not XSPV"
        );
        assert_eq!(xspv_ledger_seq(b"XSPV"), None, "short");
    }

    /// (a) S0 finalized, the high-water stays at the escrow's next Sequence and no row is left: the
    /// trigger pools an R-b with a fresh proof and the leader's next E6 carries it, no withdrawal needed.
    #[tokio::test]
    async fn finalize_wedge_trigger_proposes_a_fresh_rb_and_the_e6_follows() {
        use crate::log_entry::WD_ROLLBACK_EXPIRED;
        let pool: crate::log_withdraw::SharedSettlePool = Default::default();
        let n = std::sync::atomic::AtomicU32::new(0);
        let now = std::time::Instant::now();
        let t = hw_trigger(
            &pool,
            101,
            101,
            &[],
            fetch_counting(&n, 2000),
            &Wm(1500),
            now,
        )
        .await;
        assert_eq!(
            t,
            TriggerOutcome::Proposed {
                sequence: 101,
                ledger: 2000
            }
        );
        let b = pool.lock().unwrap().for_batch(now, 16);
        assert_eq!(b.len(), 1);
        assert_eq!((b[0].sequence, b[0].kind), (101, WD_ROLLBACK_EXPIRED));
        assert_eq!(
            b[0].entry,
            crate::log_entry::encode_wd_settle(WD_ROLLBACK_EXPIRED, &rb_proof(2000)).unwrap()
        );
        // a sweep meanwhile (no row) does not drop it, and a second trigger is not fetched
        pool.lock().unwrap().retain_rows(&[]);
        assert_eq!(pool.lock().unwrap().for_batch(now, 16).len(), 1);
        let t = hw_trigger(
            &pool,
            101,
            101,
            &[],
            fetch_counting(&n, 2001),
            &Wm(1500),
            now,
        )
        .await;
        assert_eq!(t, TriggerOutcome::Waiting, "one in flight");
        assert_eq!(n.load(std::sync::atomic::Ordering::SeqCst), 1);
        // still in flight past the rate limit (no answer yet): still not a second one
        let past = now + crate::log_withdraw::TRIGGER_EVERY;
        let t = hw_trigger(
            &pool,
            101,
            101,
            &[],
            fetch_counting(&n, 2001),
            &Wm(1500),
            past,
        )
        .await;
        assert_eq!(
            t,
            TriggerOutcome::Waiting,
            "dedupe, not only the rate limit"
        );
        assert_eq!(n.load(std::sync::atomic::Ordering::SeqCst), 1);
        // the enclave moved the high-water (an hw-only settle is OK): carried, the trigger is free
        let v = pool
            .lock()
            .unwrap()
            .answer(101, WD_ROLLBACK_EXPIRED, Ok(()), now);
        assert_eq!(v, crate::log_withdraw::SettleVerdict::Carried);
        assert!(pool.lock().unwrap().for_batch(now, 16).is_empty());
        // rate limit: not again at once, only after TRIGGER_EVERY while the condition still holds
        let t = hw_trigger(
            &pool,
            101,
            101,
            &[],
            fetch_counting(&n, 2002),
            &Wm(1500),
            now,
        )
        .await;
        assert_eq!(t, TriggerOutcome::Waiting);
        let later = now + crate::log_withdraw::TRIGGER_EVERY;
        let t = hw_trigger(
            &pool,
            101,
            101,
            &[],
            fetch_counting(&n, 2003),
            &Wm(1500),
            later,
        )
        .await;
        assert!(matches!(t, TriggerOutcome::Proposed { .. }), "{t:?}");
    }

    /// (b) the enclave runs the rule only on a proof at or above the R-c watermark; the host does not
    /// propose a trigger below it (it would be a no-op that changes nothing).
    #[tokio::test]
    async fn a_stale_trigger_proof_is_not_proposed() {
        let pool: crate::log_withdraw::SharedSettlePool = Default::default();
        let n = std::sync::atomic::AtomicU32::new(0);
        let now = std::time::Instant::now();
        let t = hw_trigger(
            &pool,
            101,
            101,
            &[],
            fetch_counting(&n, 2000),
            &Wm(2001),
            now,
        )
        .await;
        assert_eq!(
            t,
            TriggerOutcome::Stale {
                proof: 2000,
                watermark: 2001
            }
        );
        assert!(pool.lock().unwrap().for_batch(now, 16).is_empty());
        assert!(
            pool.lock().unwrap().trigger_ready(now),
            "a stale proof takes no slot"
        );
        assert!(rb_is_fresh(2000, 2000), "at the watermark is fresh");
        assert!(!rb_is_fresh(1999, 2000));
        let t = hw_trigger(
            &pool,
            101,
            101,
            &[],
            fetch_counting(&n, 2000),
            &Wm(2000),
            now,
        )
        .await;
        assert!(matches!(t, TriggerOutcome::Proposed { .. }), "{t:?}");
    }

    /// (c) a pending row at or above the escrow Sequence keeps the high-water: no trigger.
    #[tokio::test]
    async fn no_trigger_while_a_row_holds_the_escrow_sequence_or_above() {
        assert!(!hw_trigger_due(105, 101, &[101]));
        assert!(!hw_trigger_due(105, 101, &[99, 104]));
        assert!(
            hw_trigger_due(105, 101, &[99, 100]),
            "rows below P do not hold it"
        );
        let pool: crate::log_withdraw::SharedSettlePool = Default::default();
        let n = std::sync::atomic::AtomicU32::new(0);
        let now = std::time::Instant::now();
        let t = hw_trigger(
            &pool,
            105,
            101,
            &[103],
            fetch_counting(&n, 2000),
            &Wm(0),
            now,
        )
        .await;
        assert_eq!(t, TriggerOutcome::NotDue);
        assert_eq!(
            n.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "nothing fetched"
        );
        assert!(pool.lock().unwrap().for_batch(now, 16).is_empty());
    }

    /// (d) high-water below the escrow Sequence: a new withdrawal already lands at P; no trigger.
    #[tokio::test]
    async fn no_trigger_when_the_high_water_is_below_the_escrow_sequence() {
        assert!(!hw_trigger_due(100, 101, &[]));
        assert!(hw_trigger_due(101, 101, &[]), "at P it is due");
        let pool: crate::log_withdraw::SharedSettlePool = Default::default();
        let n = std::sync::atomic::AtomicU32::new(0);
        let now = std::time::Instant::now();
        let t = hw_trigger(&pool, 100, 101, &[], fetch_counting(&n, 2000), &Wm(0), now).await;
        assert_eq!(t, TriggerOutcome::NotDue);
        assert_eq!(n.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[test]
    fn log_mode_classifies_a_slot_ahead_of_the_escrow_as_pending_until_l_then_stranded() {
        use LogVerdict::*;
        assert_eq!(classify_log(101, 50, 100, 140), Consumed);
        assert_eq!(classify_log(100, 141, 100, 140), Expired);
        assert_eq!(
            classify_log(100, 140, 100, 140),
            Pending,
            "exactly L can still land"
        );
        assert_eq!(
            classify_log(100, 120, 101, 140),
            Pending,
            "S=100 still in flight below it: not an anomaly under the log"
        );
        assert_eq!(classify_log(100, 141, 101, 140), Stranded);
    }

    /// A multisigned escrow Payment, laid out canonically: TransactionType, Flags, Sequence,
    /// [DestinationTag], LastLedgerSequence, Amount, Fee, SigningPubKey (empty), Account,
    /// Destination, then sfSigners (type 15), where the walk stops.
    fn wd_tx(drops: u64, dest: [u8; 20], tag: Option<u32>) -> Vec<u8> {
        let mut b = vec![0x12, 0x00, 0x00, 0x22, 0, 0, 0, 0, 0x24, 0, 0, 0, 7];
        if let Some(t) = tag {
            b.push(0x2E);
            b.extend_from_slice(&t.to_be_bytes());
        }
        b.extend_from_slice(&[0x20, 0x1B, 0, 0, 0, 99]);
        b.push(0x61);
        b.extend_from_slice(&(drops | 0x4000_0000_0000_0000).to_be_bytes());
        b.push(0x68);
        b.extend_from_slice(&(36u64 | 0x4000_0000_0000_0000).to_be_bytes());
        b.extend_from_slice(&[0x73, 0x00, 0x81, 0x14]);
        b.extend_from_slice(&[0x11; 20]);
        b.extend_from_slice(&[0x83, 0x14]);
        b.extend_from_slice(&dest);
        b.extend_from_slice(&[0xF3, 0xE0, 0x10, 0x73, 0x21]); // sfSigners: an object the walk never reads
        b
    }
    /// TransactionIndex, an (empty) sfAffectedNodes, then sfTransactionResult = `r`.
    fn wd_meta(r: u8) -> Vec<u8> {
        vec![0x20, 0x1C, 0, 0, 0, 1, 0xF8, 0xF1, 0x03, 0x10, r]
    }
    fn rf_entry(drops: u64, dest: [u8; 20], tag: Option<u32>) -> PendingWithdrawal {
        PendingWithdrawal {
            sequence: 7,
            amount_drops: drops,
            destination: hex::encode_upper(dest),
            destination_tag: tag,
            ..Default::default()
        }
    }

    #[test]
    fn the_tx_result_is_the_metas_last_field() {
        assert_eq!(meta_tx_result(&wd_meta(0)), Some(0));
        assert_eq!(meta_tx_result(&wd_meta(125)), Some(125));
        assert_eq!(
            meta_tx_result(&[0x20, 0x1C, 0, 0, 0, 1]),
            None,
            "no 03 10 tail"
        );
        assert_eq!(meta_tx_result(&[0x10, 0x7D]), None, "too short");
        assert_eq!(meta_tx_result(&[]), None);
    }

    #[test]
    fn the_slot_tx_reads_amount_destination_and_tag_from_the_blob() {
        let d = [0x22; 20];
        let t = slot_tx(&wd_tx(5_000_000, d, Some(0x1234_5678)), &wd_meta(125));
        assert_eq!(
            t,
            SlotTx {
                result: Some(125),
                amount_drops: Some(5_000_000),
                destination: Some(d),
                destination_tag: Some(0x1234_5678),
            }
        );
        let t = slot_tx(&wd_tx(1, d, None), &wd_meta(0));
        assert_eq!((t.result, t.destination_tag), (Some(0), None));
        // an IOU Amount (top bit set) is not a native amount: no content match is possible
        let mut iou = wd_tx(1, d, None);
        let at = iou.iter().position(|&x| x == 0x61).unwrap();
        iou[at + 1] |= 0x80;
        assert_eq!(slot_tx(&iou, &wd_meta(125)).amount_drops, None);
    }

    #[test]
    fn r_f_needs_the_rows_own_content() {
        let d = [0x22; 20];
        let t = slot_tx(&wd_tx(5_000_000, d, Some(9)), &wd_meta(125));
        assert!(slot_tx_matches_row(&t, &rf_entry(5_000_000, d, Some(9))));
        assert!(
            !slot_tx_matches_row(&t, &rf_entry(5_000_001, d, Some(9))),
            "amount"
        );
        assert!(
            !slot_tx_matches_row(&t, &rf_entry(5_000_000, [0x23; 20], Some(9))),
            "destination"
        );
        assert!(
            !slot_tx_matches_row(&t, &rf_entry(5_000_000, d, Some(8))),
            "tag value"
        );
        assert!(
            !slot_tx_matches_row(&t, &rf_entry(5_000_000, d, None)),
            "tag presence"
        );
        let mut bad = rf_entry(5_000_000, d, Some(9));
        bad.destination = "not hex".into();
        assert!(
            !slot_tx_matches_row(&t, &bad),
            "an unreadable row destination never matches"
        );
    }

    #[test]
    fn r_f_only_for_a_tec_result_on_the_rows_own_payment_finalize_only_for_tes() {
        use ConsumedSettle::*;
        // tes: finalize, never R-f, whatever the content (the enclave flips a different tx to R-a)
        assert_eq!(consumed_settle(Some(0), true), Finalize);
        assert_eq!(consumed_settle(Some(0), false), Finalize);
        // unreadable result: finalize, the enclave reads the field and answers (-3221 flips to R-f)
        assert_eq!(consumed_settle(None, true), Finalize);
        // tec on the row's own Payment: R-f, never finalize
        for r in [100u8, 125, 199] {
            assert_eq!(consumed_settle(Some(r), true), FailedLanding, "result {r}");
            assert!(
                matches!(consumed_settle(Some(r), false), NoKind(_)),
                "result {r}, other content"
            );
        }
        // outside tes/tec: nothing
        for r in [1u8, 99, 200, 255] {
            assert!(
                matches!(consumed_settle(Some(r), true), NoKind(_)),
                "result {r}"
            );
        }
    }

    /// B6 kind-5 gate: off, a tec on the row's own Payment is proposed as a finalize (pre-R-f); on, R-f.
    /// Nothing else changes either way.
    #[test]
    fn the_kind5_gate_turns_r_f_into_the_pre_r_f_finalize() {
        use ConsumedSettle::*;
        for r in [100u8, 125, 199] {
            assert_eq!(consumed_settle_gated(Some(r), true, true), FailedLanding);
            assert_eq!(
                consumed_settle_gated(Some(r), true, false),
                Finalize,
                "gated off"
            );
            for k5 in [true, false] {
                assert!(matches!(
                    consumed_settle_gated(Some(r), false, k5),
                    NoKind(_)
                ));
            }
        }
        for k5 in [true, false] {
            assert_eq!(consumed_settle_gated(Some(0), true, k5), Finalize);
            assert_eq!(consumed_settle_gated(None, true, k5), Finalize);
            assert!(matches!(
                consumed_settle_gated(Some(200), true, k5),
                NoKind(_)
            ));
        }
    }

    /// The cut's crossing rule: only the row's own Payment, with a tes or tec result, has a
    /// historical form after the cut (kind 2 / kind 6).
    #[test]
    fn the_historical_kind_after_a_cut() {
        use crate::log_entry::{WD_FINALIZE_HISTORICAL as K2, WD_ROLLBACK_FAILED_HISTORICAL as K6};
        assert_eq!(historical_kind(Some(0), true), Ok(K2));
        for r in [100u8, 125, 199] {
            assert_eq!(historical_kind(Some(r), true), Ok(K6), "{r}");
            assert!(historical_kind(Some(r), false).is_err(), "{r}");
        }
        assert!(historical_kind(Some(0), false)
            .unwrap_err()
            .contains("not the row's own Payment"));
        assert!(historical_kind(None, true)
            .unwrap_err()
            .contains("unreadable"));
        for r in [1u8, 99, 200, 255] {
            assert!(historical_kind(Some(r), true).is_err(), "{r}");
        }
    }

    /// The R-f transport: kind 5 with the ledger's own validations; kind 6 when they are not
    /// buffered (an orchestrator restart) or the enclave refused kind 5 as below the pin, if kind 6
    /// is on cluster-wide; otherwise the row is deferred (stays pending) with the reason named.
    #[test]
    fn r_f_is_proven_historically_without_its_ledgers_validations_when_kind6_is_on() {
        use FailedLandingProof::*;
        let h = "AB";
        for k6 in [
            None,
            Some("member x has not reported its kind-6 capability"),
        ] {
            assert_eq!(failed_landing_proof(true, false, k6, h), Direct, "{k6:?}");
        }
        // no buffered validations
        assert_eq!(failed_landing_proof(false, false, None, h), Historical);
        // below the pin (kind 5 refused -3077), validations or not
        assert_eq!(failed_landing_proof(true, true, None, h), Historical);
        assert_eq!(failed_landing_proof(false, true, None, h), Historical);
        // kind 6 off: deferred, with the reason; never kind 5 on a ledger the enclave refused
        let why = "member x has not reported its kind-6 capability";
        for (have, hist, what) in [
            (false, false, "no buffered validations"),
            (true, true, "below the pin"),
            (false, true, "below the pin"),
        ] {
            match failed_landing_proof(have, hist, Some(why), h) {
                Defer(r) => {
                    assert!(r.contains(what), "{r}");
                    assert!(
                        r.contains("R-f historical (kind 6) not enabled cluster-wide"),
                        "{r}"
                    );
                    assert!(r.contains(why) && r.contains(h), "{r}");
                }
                other => panic!("{have} {hist}: {other:?}"),
            }
        }
    }

    /// The sweep's hand-off to the pool for an R-f without its ledger's validations: with kind 6 on
    /// cluster-wide the kind-6 bundle is pooled and goes into a batch as a kind-6 entry; with it off
    /// nothing is pooled, nothing backs off, and the row is offered again by the next pass.
    #[test]
    fn a_tec_row_without_validations_is_pooled_as_kind6_or_left_pending() {
        use crate::log_entry::{WD_ROLLBACK_FAILED, WD_ROLLBACK_FAILED_HISTORICAL as K6};
        use crate::log_withdraw::{SettleOffered, SettlePool};
        let now = std::time::Instant::now();
        let blob = vec![0x58, 0x48, 0x57, 0x46, 1];
        let pool = |k6_members: bool| {
            let mut p = SettlePool::new(true);
            let m = [libp2p::PeerId::random(), libp2p::PeerId::random()];
            p.set_members(m.to_vec());
            p.set_enclave_kind5_at(true, now);
            p.set_enclave_kind6_at(true, now);
            for x in m {
                p.record_member_caps(x, true, now);
                p.record_member_caps_kind6(x, k6_members, now);
            }
            p
        };
        // on: the sweep's plan is the historical one, and the pool carries it as kind 6
        let mut p = pool(true);
        let blocker = p.kind6_blocker(now);
        assert_eq!(
            failed_landing_proof(false, p.wants_historical(9), blocker.as_deref(), "AB"),
            FailedLandingProof::Historical
        );
        assert_eq!(p.offer(9, K6, blob.clone(), now), SettleOffered::New);
        let b = p.for_batch(now, 16);
        assert_eq!(
            (b[0].sequence, b[0].kind, b[0].blob.clone()),
            (9, K6, blob.clone())
        );
        // off (the members do not report kind 6): deferred, nothing pooled or backing off
        let mut p = pool(false);
        let blocker = p.kind6_blocker(now);
        assert!(matches!(
            failed_landing_proof(false, false, blocker.as_deref(), "AB"),
            FailedLandingProof::Defer(_)
        ));
        assert!(p.for_batch(now, 16).is_empty());
        assert!(!p.has_ready(now));
        // kind 5 is still on; once the members report kind 6 the very next offer goes in
        assert!(p.kind5());
        assert_eq!(
            p.offer(9, WD_ROLLBACK_FAILED, vec![1], now),
            SettleOffered::New,
            "not backing off"
        );
    }

    #[test]
    fn the_historical_kind_when_asked_or_when_the_validations_are_gone() {
        use crate::log_entry::{WD_FINALIZE, WD_FINALIZE_HISTORICAL};
        assert_eq!(consumed_kind(false, true, false), Some(WD_FINALIZE));
        assert_eq!(consumed_kind(false, true, true), Some(WD_FINALIZE));
        assert_eq!(
            consumed_kind(false, false, false),
            None,
            "wait for validations"
        );
        assert_eq!(
            consumed_kind(false, false, true),
            Some(WD_FINALIZE_HISTORICAL)
        );
        assert_eq!(
            consumed_kind(true, true, false),
            Some(WD_FINALIZE_HISTORICAL),
            "the enclave refused the ordinary finalize below the pin"
        );
    }

    #[test]
    fn slot_consumed_when_sequence_moved_past_s() {
        let e = entry(100, 140);
        // escrow.Sequence past S -> consumed, regardless of the ledger/window.
        assert_eq!(classify(101, 50, &e), Verdict::SlotConsumed);
        assert_eq!(classify(101, 200, &e), Verdict::SlotConsumed);
        assert_eq!(classify(999, 141, &e), Verdict::SlotConsumed);
    }

    #[test]
    fn expired_only_when_free_and_strictly_past_l() {
        let e = entry(100, 140);
        assert_eq!(classify(100, 141, &e), Verdict::Expired);
        assert_eq!(classify(100, 10_000, &e), Verdict::Expired);
    }

    #[test]
    fn pending_when_free_and_window_open_including_exactly_l() {
        let e = entry(100, 140);
        assert_eq!(classify(100, 139, &e), Verdict::Pending);
        // Boundary: exactly L is still PENDING — the Payment can validate at L. This is the
        // mirror of the enclave's R-b `ledger <= L -> -74`; a `>=` here would false-expire a
        // withdrawal that then lands, which the enclave would (correctly) refuse to roll back.
        assert_eq!(classify(100, 140, &e), Verdict::Pending);
    }

    #[test]
    fn anomaly_when_sequence_is_behind_s() {
        let e = entry(100, 140);
        assert_eq!(classify(99, 200, &e), Verdict::Anomaly);
        assert_eq!(classify(0, 200, &e), Verdict::Anomaly);
    }

    // ── journal: persistence + identity ────────────────────────────────────

    #[test]
    fn load_missing_file_is_empty_not_error() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("wr-journal-missing-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let j = Journal::load(&path).expect("missing file -> empty journal");
        assert!(j.is_empty());
    }

    #[test]
    fn save_then_load_round_trips() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("wr-journal-rt-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut j = Journal::default();
        j.upsert(entry(100, 140));
        j.upsert(entry(101, 141));
        j.save(&path).expect("save");
        let back = Journal::load(&path).expect("load");
        assert_eq!(back.entries, j.entries);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn corrupt_file_is_an_error_not_silent_empty() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("wr-journal-corrupt-{}.json", std::process::id()));
        std::fs::write(&path, b"{ not json ]").unwrap();
        assert!(
            Journal::load(&path).is_err(),
            "a corrupt journal must error, never silently strand in-flight rows"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn upsert_replaces_same_slot_and_remove_drops_it() {
        let mut j = Journal::default();
        j.upsert(entry(100, 140));
        j.upsert(entry(100, 999)); // same (escrow, sequence) -> replace, not duplicate
        assert_eq!(j.len(), 1);
        assert_eq!(
            j.find("rEscrowAccountForTesting000000000", 100)
                .unwrap()
                .last_ledger_sequence,
            999
        );
        assert!(j.remove("rEscrowAccountForTesting000000000", 100));
        assert!(!j.remove("rEscrowAccountForTesting000000000", 100));
        assert!(j.is_empty());
    }

    #[test]
    fn distinct_slots_coexist() {
        let mut j = Journal::default();
        j.upsert(entry(100, 140));
        j.upsert(entry(101, 140));
        assert_eq!(j.len(), 2);
    }

    // ── find_target_index: lookup by RECOMPUTED tx id ──────────────────────

    #[test]
    fn find_target_index_matches_by_recomputed_tx_id() {
        // Arbitrary blobs: find_target_index recomputes the id from the bytes, so the lookup
        // is exercised without a real signed tx (tx_shamap's own suite covers the hash).
        let b0 = hex::encode([0xAAu8; 40]);
        let b1 = hex::encode([0xBBu8; 40]);
        let b2 = hex::encode([0xCCu8; 40]);
        let ledger = serde_json::json!({
            "ledger": { "transactions": [
                { "tx_blob": b0, "meta": "00" },
                { "tx_blob": b1, "meta": "00" },
                { "tx_blob": b2, "meta": "00" },
            ]}
        });
        let target = crate::tx_shamap::tx_id(&[0xBBu8; 40]);
        assert_eq!(find_target_index(&ledger, &target), Some(1));
        let absent = crate::tx_shamap::tx_id(&[0xDDu8; 40]);
        assert_eq!(find_target_index(&ledger, &absent), None);
    }

    #[test]
    fn find_target_index_handles_missing_and_bad_blobs() {
        let good = hex::encode([0x11u8; 40]);
        let ledger = serde_json::json!({
            "ledger": { "transactions": [
                { "meta": "00" },                 // no tx_blob -> skip
                { "tx_blob": "zz", "meta": "00" },// bad hex -> skip
                { "tx_blob": good, "meta": "00" },
            ]}
        });
        let target = crate::tx_shamap::tx_id(&[0x11u8; 40]);
        assert_eq!(find_target_index(&ledger, &target), Some(2));
        // no transactions array at all
        assert_eq!(
            find_target_index(&serde_json::json!({ "ledger": {} }), &target),
            None
        );
    }

    #[test]
    fn reconcile_outcome_terminality() {
        assert!(ReconcileOutcome::Finalized.is_terminal());
        assert!(ReconcileOutcome::RolledBackStolen.is_terminal());
        assert!(ReconcileOutcome::RolledBackExpired.is_terminal());
        assert!(!ReconcileOutcome::StillPending.is_terminal());
        assert!(!ReconcileOutcome::Deferred("x".into()).is_terminal());
        assert!(!ReconcileOutcome::Anomaly("x".into()).is_terminal());
    }

    #[test]
    fn decode_tx_id_requires_32_bytes() {
        assert!(decode_tx_id(&"AB".repeat(32)).is_some());
        assert!(decode_tx_id(&"AB".repeat(31)).is_none()); // 31 bytes
        assert!(decode_tx_id("nothex").is_none());
    }

    // ── rc partition (auditor Ruling-1(a) fail-loud) ───────────────────────

    const B: i64 = crate::attested_clock::SPV_HOST_RC_BASE; // -200

    #[test]
    fn rc_partition_retryable_set() {
        // ecall transients
        for rc in [-60, -70, -71, -74, -77, -81, -87] {
            assert!(rc_is_retryable(rc), "ecall rc {rc} must be retryable");
        }
        // SPV-band transients: under-quorum(-8)/hash(-9)/badsig(-10)/not-in-UNL(-11)/path(-12)
        for off in [-8, -9, -10, -11, -12] {
            assert!(rc_is_retryable(B + off), "spv {off} must be retryable");
        }
    }

    #[test]
    fn rc_partition_anomaly_is_fail_loud_default() {
        // enclave terminals
        for rc in [-17, -72, -73] {
            assert!(
                !rc_is_retryable(rc),
                "enclave rc {rc} must be a terminal anomaly"
            );
        }
        // SPV parse-reject / producer-bug / internal family -> anomaly
        for off in [-1, -7, -13, -14, -17, -19, -20, -21, -22, -99] {
            assert!(
                !rc_is_retryable(B + off),
                "spv {off} (settled/producer) must be a terminal anomaly"
            );
        }
        // unmapped codes default to anomaly (fail-loud), never silent retry
        for rc in [-5000, -1, -100, 0, 42] {
            assert!(
                !rc_is_retryable(rc),
                "unmapped rc {rc} must default to anomaly"
            );
        }
    }

    // ── Follower reserve: delivery bookkeeping ─────────────────────────────

    fn owed(seq: u32, signers: &[&str], settled: bool) -> PendingWithdrawal {
        PendingWithdrawal {
            escrow: "rEsc".into(),
            sequence: seq,
            undelivered: signers.iter().map(|s| s.to_string()).collect(),
            settled,
            ..Default::default()
        }
    }

    #[test]
    fn strict_order_a_signer_owed_an_earlier_request_is_not_asked_a_later_one() {
        let j = vec![owed(100, &["node-3"], false), owed(101, &[], false)];
        assert!(
            signer_owed_earlier(&j, "node-3", 102),
            "node-3 still owes 100 — 102 must queue behind it"
        );
        assert!(!signer_owed_earlier(&j, "node-2", 102));
        assert!(
            !signer_owed_earlier(&j, "node-3", 100),
            "its own entry is not 'earlier'"
        );
    }

    #[test]
    fn next_owed_is_the_lowest_sequence_for_that_signer() {
        let j = vec![
            owed(105, &["node-3"], false),
            owed(101, &["node-3", "node-2"], true),
            owed(103, &["node-2"], false),
        ];
        assert_eq!(next_owed(&j, "node-3").map(|e| e.sequence), Some(101));
        assert_eq!(next_owed(&j, "node-2").map(|e| e.sequence), Some(101));
        assert_eq!(next_owed(&j, "node-1"), None);
    }

    fn tmp_journal(name: &str) -> (JournalHandle, std::path::PathBuf) {
        let p = std::env::temp_dir().join(format!("wd-journal-{name}-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&p);
        (JournalHandle::open(&p).unwrap(), p)
    }

    #[test]
    fn settled_entry_is_kept_until_every_signer_has_it() {
        let (j, p) = tmp_journal("settle");
        j.record(owed(100, &["node-3"], false));
        j.settle("rEsc", 100);
        let s = j.snapshot();
        assert_eq!(
            s.len(),
            1,
            "settled here but node-3 is still owed it — kept"
        );
        assert!(s[0].settled);
        j.delivered("rEsc", 100, "node-3");
        assert!(
            j.snapshot().is_empty(),
            "settled AND delivered everywhere — dropped"
        );
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn delivered_before_settled_keeps_it_for_reconcile() {
        let (j, p) = tmp_journal("deliver");
        j.record(owed(100, &["node-3"], false));
        j.delivered("rEsc", 100, "node-3");
        let s = j.snapshot();
        assert_eq!(
            s.len(),
            1,
            "everyone has it but this node has not settled it yet"
        );
        assert!(s[0].undelivered.is_empty() && !s[0].settled);
        j.settle("rEsc", 100);
        assert!(j.snapshot().is_empty());
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn a_fully_delivered_entry_settles_away_immediately() {
        let (j, p) = tmp_journal("plain");
        j.record(owed(100, &[], false));
        j.settle("rEsc", 100);
        assert!(
            j.snapshot().is_empty(),
            "nobody owed — settled = gone, as before"
        );
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn journal_with_the_old_shape_still_loads() {
        let old = r#"{"entries":[{"escrow":"rEsc","sequence":7,"last_ledger_sequence":9,"amount_drops":1,
            "destination":"rD","destination_tag":null,"submitted_hash":null,"user_id":"u","reserved_at_ms":0}]}"#;
        let j: Journal = serde_json::from_str(old).unwrap();
        assert_eq!(j.entries[0].sequence, 7);
        assert!(
            j.entries[0].undelivered.is_empty()
                && !j.entries[0].settled
                && j.entries[0].tx_json.is_none()
        );
    }

    #[test]
    fn enclave_rows_unknown_to_the_journal_are_reconciled_too() {
        let row = |s: u32| crate::perp_client::EnclavePendingRow {
            sequence: s,
            last_ledger_sequence: s + 20,
            amount_drops: 5,
            destination_hex: "aa".into(),
            destination_tag: None,
            user_id: "u".into(),
        };
        let journal = vec![owed(100, &[], false), owed(101, &[], true)];
        let got =
            enclave_rows_missing_from_journal(&[row(100), row(101), row(102)], &journal, "rEsc");
        let seqs: Vec<u32> = got.iter().map(|e| e.sequence).collect();
        assert_eq!(seqs, vec![101, 102], "100 is reconciled from the journal; a settled journal entry or an unknown row comes from the enclave");
        assert_eq!(got[1].last_ledger_sequence, 122);
        assert_eq!(got[1].escrow, "rEsc");
    }
}
