//! REQ-β4.2 X-β4.2-2/3 — Path A pre-flight capacity-check (the STATIC half of
//! the two-layer operator-safety gate, `feedback_rehearse_before_irreversible`).
//!
//! Reads the actual sealed state on a node and compares it, BEFORE any «go»,
//! against every capacity limit the migration depends on: the export ciphertext
//! buffer (bytes), the enclave heap (bytes, PEAK not payload — X-β4.2-3), and
//! the file-count ceilings (manifest + per-shard — X-β4.2-2). Any breach is a
//! hard STOP. This is the check that, had it existed, would have printed
//! "10 MB state > 4 MB export buffer → CANNOT MIGRATE" before the 2026-07-27
//! migration was ever authorized, instead of the operator learning it by the
//! export failing at the destructive step.
//!
//! Thresholds are FIXED invariants, NOT operator-tunable (RESP-β4.2 Q-β4.2-4):
//! an operator who could lower a margin "to make it fit" reconstructs the very
//! blind-authorization failure this gate exists to prevent.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};

/// Capacity limits, MIRRORED from `EthSignerEnclave/Enclave/PathALimits.h`
/// (`PATH_A_EXPORT_CIPHER_BUF_SIZE`, `PATH_A_MANIFEST_MAX_FILES`,
/// `PATH_A_ENCLAVE_HEAP_MAX_BYTES`) and `EnclaveLimits.h`
/// (`ENCLAVE_LIMITS_PERP_STATE_MAX_FILES_PER_SHARD`).
///
/// The AUTHORITATIVE guard is the C++ `static_assert` in PathALimits.h that ties
/// the buffer/manifest to the caps at compile time; these constants mirror it for
/// the operator-facing pre-flight. Keep in lockstep (a future `build.rs` could
/// parse the header). Conservative by construction: a mirror that drifts LOW only
/// makes this gate STOP *earlier* (safe); a mirror drifting HIGH is caught by the
/// dynamic `--dry-run` rehearsal (the other half of the gate) and by the export's
/// own runtime buffer check.
pub mod limits {
    /// PATH_A_EXPORT_CIPHER_BUF_SIZE — host allocates this for the ciphertext.
    pub const EXPORT_CIPHER_BUF_BYTES: u64 = 16 * 1024 * 1024;
    /// Enclave.config.xml HeapMaxSize (0x4000000).
    pub const ENCLAVE_HEAP_MAX_BYTES: u64 = 64 * 1024 * 1024;
    /// PATH_A_MANIFEST_MAX_FILES — one manifest entry per resealed file.
    pub const MANIFEST_MAX_FILES: u64 = 512;
    /// ENCLAVE_LIMITS_PERP_STATE_MAX_FILES_PER_SHARD.
    pub const PERP_STATE_MAX_FILES_PER_SHARD: u64 = 216;
    /// Export holds plaintexts + composite + payload at once ≈ 2.5–3× payload
    /// (X-β4.2-3: the heap axis fails at the PEAK, not the flat payload — the
    /// observed -99 was heap OOM before the buffer check).
    pub const HEAP_PEAK_FACTOR: u64 = 3;
    /// Approx per-file SGX seal overhead (sgx_sealed_data_t header+MAC), used to
    /// back out a plaintext estimate from on-disk sealed sizes.
    pub const SEAL_OVERHEAD_BYTES: u64 = 592;

    // ── AC-E1-3 (#131 E-1) perp-meta schema pre-flight ──────────────────────
    /// Byte offset of `plain_text_offset` (u32 LE) in `sgx_sealed_data_t`, right after
    /// `sgx_key_request_t`(512). SGX fills it with the ENCRYPTED-text length — i.e. the
    /// sizeof the sealed struct (the PerpMeta plaintext). THIS is the number we classify on.
    ///
    /// ⚠️ It is NOT `payload_size` (below). `seal_part` seals the β18 section stamp as
    /// ADDITIONAL AUTHENTICATED DATA, so from β18 on a section's `payload_size`
    /// (= encrypt_txt_len + add_mac_txt_len) is 16 BYTES LARGER than the plaintext. Reading
    /// payload_size as the plaintext length false-STOPped a live GAP-B migration: a plain
    /// b18 meta (192B) seals with a 16B stamp and reads back 208 at offset 528, which matches
    /// no golden → "Unknown" → STOP. `plain_text_offset` is the plaintext either way (it
    /// equals payload_size for a legacy unstamped section, aad=0). Read WITHOUT unsealing.
    pub const PLAIN_TEXT_OFFSET: u64 = 512;
    /// Byte offset of `sgx_aes_gcm_data_t.payload_size` (u32 LE) = encrypt_txt_len +
    /// add_mac_txt_len. Used only for the fixed-header overhead self-check and to bound the
    /// AAD; the plaintext length comes from `PLAIN_TEXT_OFFSET`.
    pub const SEALED_PAYLOAD_SIZE_OFFSET: u64 = 528;
    /// Sanity bound on a section's AAD (`payload_size − plaintext`): 0 for a legacy
    /// unstamped section, 16 for a β18+ section stamp. Bounded generously so a future stamp
    /// growth does not re-introduce the false-STOP this gate just fixed — the plaintext
    /// length is read directly, so it does not depend on this.
    pub const SEAL_SECTION_STAMP_MAX: u64 = 64;
    /// Plausible fixed sealed-header overhead band (`sizeof(sgx_sealed_data_t)` ≈
    /// 560; bracketed generously). `file_size − payload_len` must fall here, else
    /// the value read at offset 528 is not a trustworthy payload length → STOP.
    pub const SEAL_HEADER_MIN: u64 = 520;
    pub const SEAL_HEADER_MAX: u64 = 640;
    /// Golden perp-meta plaintext sizes — MIRROR of the enclave static_asserts in
    /// `EthSignerEnclave/Enclave/perp_meta_schema.h` (β7=88, β8=120, β9=128, β10=136,
    /// β12=144). Keep in lockstep with that header (its static_asserts are the
    /// authoritative freeze). Any known-legacy size is migratable (the current enclave's
    /// schema-aware load upgrades it in place); the current size is a no-op; else STOPs.
    pub const PERP_META_LEGACY_B7_LEN: u64 = 88;
    pub const PERP_META_B8_LEN: u64 = 120;
    /// β9 = β8 + 8 (D-2 last_credited_ledger watermark).
    pub const PERP_META_B9_LEN: u64 = 128;
    /// β10 = β9 + 8 (#131 AC-BASE-3″ baseline_epoch). β10 and β11 both sealed this.
    pub const PERP_META_B10_LEN: u64 = 136;
    /// β12 = β10 + 8 (#131 AC-BASE-2″ P2-c reserves_ledger_floor). β12 and β13 both
    /// sealed this — β13 changed no perp-meta field.
    pub const PERP_META_B12_LEN: u64 = 144;
    /// β14 = β12 + 8 (#131 P3 C-P3-5 spv_deposits_mandatory_from).
    pub const PERP_META_B14_LEN: u64 = 152;
    /// β15 = β14 + 8 (#131 Safe projection base_projection_confirmed_epoch).
    pub const PERP_META_B15_LEN: u64 = 160;
    /// β16 = β15 + 16 (trusted-price attested clock: attested_ledger_seq + attested_close_time).
    pub const PERP_META_B16_LEN: u64 = 176;
    /// β17 = β16 + 8 (trusted-price price_publisher_disabled_mask, the RESTRICT dial).
    pub const PERP_META_B17_LEN: u64 = 184;
    /// β18 = β17 + 8 (`save_seq`, the torn-set discriminator). No longer current — GAP B
    /// froze it as a legacy and appended 8 more bytes (below).
    ///
    /// The section-version stamp lives in each section's sealed AAD precisely so the meta
    /// size would NOT move — and then the discriminator had to be re-keyed from
    /// `state_version` to a save counter, which needed a home in meta. So the size moves
    /// after all, and this mirror is exactly the thing that has been two schemas behind the
    /// enclave once before and surfaced as a false STOP under live-migration pressure.
    pub const PERP_META_B18_LEN: u64 = 192;
    /// GAP B (β19) = β18 + 8. The 8 bytes are the withdrawal reserve/reconcile scalars
    /// (`withdrawal_sequence_high_water` and `pending_withdrawal_count`). No longer current —
    /// the enclave froze it as `PerpMetaLegacyGapB` (200) and appended 8 more (below).
    pub const PERP_META_B19_LEN: u64 = 200;
    /// β20 = GAP B + 8. `pending_row_semantics` (u32) + an explicit u32 pad: the rule the
    /// in-flight withdrawal rows were reserved under. No longer current — frozen by the enclave
    /// as `PerpMetaLegacyB20` (208) when F-3 appended 24 more bytes (below).
    pub const PERP_META_B20_LEN: u64 = 208;
    /// β21 = β20 + 24. F-3: the funding clock + the interval's two fill-VWAP accumulators.
    /// No longer current — frozen by the enclave as `PerpMetaLegacyB21` (232) when B22 appended
    /// 8 more bytes (below).
    pub const PERP_META_B21_LEN: u64 = 232;
    /// β22 = β21 + 8. `bad_debt` (i64): the insurance shortfall, booked explicitly. No longer
    /// current — frozen by the enclave as `PerpMetaLegacyB22` (240) when B23 appended 8 more
    /// bytes (below).
    pub const PERP_META_B22_LEN: u64 = 240;
    /// β23 = β22 + 8. One u64 appended (`price_publisher_restrict_seq`). No longer current —
    /// frozen by the enclave as `PerpMetaLegacyB23` (248) when B24 appended the escrow posture.
    pub const PERP_META_B23_LEN: u64 = 248;
    /// β24 = β23 + 24. The escrow posture (2 × u32 + 2 × u64). No longer current — frozen by
    /// the enclave as `PerpMetaLegacyB24` (272) when B25 appended the network-fee counter.
    pub const PERP_META_B24_LEN: u64 = 272;
    /// β25 = β24 + 8 — CURRENT. One i64 appended (`total_network_fee_xrp`).
    /// The enclave `static_assert(sizeof(PerpMeta) == 280)`; this mirror follows.
    pub const PERP_META_B25_LEN: u64 = 280;

    // ── The incremental sealed-state store (enclave perp_state_manifest.h) ──
    /// `PERP_MANIFEST_V1_PLAIN_LEN` (`perp_state_sections.h`, static_assert == 15008): the
    /// plaintext of `s<shard>_perp_manifest.sealed`, which carries PerpMeta and the log snapshot
    /// inline plus one 56-byte entry per chunk. After an enclave on this store has saved once,
    /// the legacy `s<shard>_perp_meta.sealed` is removed (its S8 cleanup), so the manifest is the
    /// meta carrier. Mirrored by `scripts/check-meta-sizes-vs-enclave.sh`.
    /// The log snapshot inside the manifest carries the node's refusal record (the batches it
    /// retired or refused). Record v7 stores each retired batch's term, so the manifest
    /// plaintext grew again.
    /// B24 (the escrow posture in PerpMeta, +24) grew it again: 15008 -> 15032. B25 (the
    /// network-fee counter, +8 in PerpMeta, the log snapshot carrying it too) grew it to 15040.
    /// Log snapshot v8 (the last pinned mark price and its ledger time, +26) grew it to 15066.
    pub const PERP_MANIFEST_V1_PLAIN_LEN: u64 = 15066;
    /// The manifest v1 plaintext of the build before that (log snapshot v7, PerpMeta B25). An
    /// enclave on that build saved it, and the current enclave loads it. Classified as the same
    /// meta carrier, so a Path-A pre-flight on an OLD node of that build still recognises its
    /// manifest.
    pub const PERP_MANIFEST_V1_PREV_PLAIN_LEN: u64 = 15040;
    /// PerpMeta B24 (before the network-fee counter). Kept for the same reason.
    pub const PERP_MANIFEST_V1_PREV2_PLAIN_LEN: u64 = 15032;
    /// PerpMeta B23, refusal record v7 (before the escrow posture). Kept for the same reason.
    pub const PERP_MANIFEST_V1_PREV3_PLAIN_LEN: u64 = 15008;
    /// Refusal record v6 (before each entry's term). Kept for the same reason.
    pub const PERP_MANIFEST_V1_PREV4_PLAIN_LEN: u64 = 14944;
    /// The manifest v1 plaintext before the refusal record was added. Kept for the same reason.
    pub const PERP_MANIFEST_V1_PREV5_PLAIN_LEN: u64 = 14356;
}

/// One limit check with the numbers behind the verdict.
#[derive(Debug, Clone)]
pub struct CapacityCheck {
    pub axis: &'static str,
    pub usage: u64,
    pub limit: u64,
    pub unit: &'static str,
    pub ok: bool,
}

impl CapacityCheck {
    fn new(axis: &'static str, usage: u64, limit: u64, unit: &'static str) -> Self {
        Self {
            axis,
            usage,
            limit,
            ok: usage <= limit,
            unit,
        }
    }
    /// margin = limit/usage (how much headroom); <1.0 means breach.
    pub fn margin(&self) -> f64 {
        if self.usage == 0 {
            f64::INFINITY
        } else {
            self.limit as f64 / self.usage as f64
        }
    }
}

/// Assessment of a node's sealed state against the migration capacity limits.
#[derive(Debug, Clone)]
pub struct CapacityReport {
    pub total_sealed_bytes: u64,
    /// LOGICAL files: what the export composite and the manifest carry. A store chunk held in
    /// two slots (`.a` / `.b`) is one logical file; a store manifest is two (meta and log).
    pub total_files: u64,
    /// Files on disk (slots counted one by one). Shown, never checked: the limits apply to what
    /// the migration carries.
    pub physical_files: u64,
    /// Conservative plaintext estimate = sealed − files×overhead (the export
    /// buffer holds plaintext; using the on-disk sealed size as an upper bound
    /// if the subtraction underflows).
    pub est_payload_bytes: u64,
    pub est_heap_peak_bytes: u64,
    /// shard_id → number of LOGICAL perp-state files in that shard.
    pub perp_files_by_shard: BTreeMap<u32, u64>,
    pub checks: Vec<CapacityCheck>,
    /// AC-E1-3: per-shard perp-meta schema findings (β7 88B / β8 120B / β9 128B →
    /// migratable, β10/β11 136B → migratable (P2-c), β12 144B → already current, else STOP).
    pub perp_meta_findings: Vec<MetaSchemaFinding>,
}

/// AC-E1-3: classification of a sealed `s<shard>_perp_meta.sealed` by its exact
/// plaintext length, decided BEFORE the irreversible ceremony.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetaSchema {
    /// == 88: the β7 pre-#131 schema. The current enclave's schema-aware load upgrades
    /// it in place. Migratable.
    LegacyB7,
    /// == 120: the β8 schema (custody ledger, no watermark). Schema-aware load upgrades
    /// it in place. Migratable.
    LegacyB8,
    /// == 128: the β9 schema (D-2 watermark, no baseline_epoch). Schema-aware load
    /// upgrades it into β10 (LEGACY_B9 → zero-fill baseline_epoch). Migratable.
    LegacyB9,
    /// == 136: the β10/β11 schema (baseline_epoch, no reserves_ledger_floor). Schema-aware
    /// load upgrades it into β12 (LEGACY_B10 → zero-fill reserves_ledger_floor). Migratable
    /// — this is the OLD size for a β11→β12 (P2-c) migration.
    LegacyB10,
    /// == 144: the β12/β13 schema (reserves_ledger_floor, no spv_deposits_mandatory_from).
    /// Schema-aware load upgrades it into β14 (LEGACY_B12 → zero-fill the SPV-deposit
    /// boundary). Migratable — this is the OLD size for a β13→β14 (P3) migration.
    LegacyB12,
    /// == 152: the β14 schema. It was "already current" until β15 appended
    /// `base_projection_confirmed_epoch`; the schema-aware load upgrades it in place,
    /// zero-filling that field — which HALTS reserves publishing until the cluster
    /// confirms a Base projection, deliberately, so a migration cannot inherit a sync it
    /// never verified. Migratable.
    ///
    /// This mirror has silently lagged the enclave across TWO schema bumps before and
    /// surfaced as a false STOP under live-migration pressure; the drift gate
    /// (`scripts/check-meta-sizes-vs-enclave.sh`) exists because a lockstep comment did
    /// not prevent it.
    LegacyB14,
    /// == 160: the β15 schema. It was "already current" until β16 appended the attested
    /// clock and β17 the publisher RESTRICT dial. The schema-aware load upgrades it in
    /// place, zero-filling both — which means a migrated enclave starts with NO attested
    /// time. That is the fail-safe reading and it is inert today, because the split halt
    /// that would refuse on a stale mark lives behind `PRICE_SIGNED_PATH_ENABLED` and no
    /// publishers are anchored. It stops being inert the moment they are. Migratable.
    LegacyB15,
    /// == 176: the β16 schema (attested clock, no RESTRICT dial). Upgrades in place,
    /// zero-filling `price_publisher_disabled_mask` — i.e. no publisher inherits a
    /// disabled bit, which is the safe direction: a migration cannot silently carry a
    /// RESTRICT nobody re-authorised, and cannot silently drop one either, since at zero
    /// anchored publishers the mask means nothing yet. Migratable.
    LegacyB16,
    /// == 184: the β17 schema. Migratable — the β18 load zero-fills `save_seq`, so the
    /// first β18 save writes 1 and stamps every section. Until that save happens no section
    /// carries a stamp and the cross-section check stays disarmed, which is correct: there
    /// is no reference value to compare against yet.
    LegacyB17,
    /// == 192: the β18 schema. GAP B load upgrades it to 200 (zero-fills the withdrawal
    /// high-water + pending-withdrawal count). Migratable — this is the OLD size for a
    /// β18 → GAP B migration.
    LegacyB18,
    /// == 200: the GAP B (β19) schema. Upgrades in place, zero-filling
    /// `pending_row_semantics` (only a successor's import reads it; the first save writes the
    /// constant) and the F-3 funding fields. Migratable.
    LegacyB19,
    /// == 208: the β20 schema (live 1646a12a). Upgrades in place, zero-filling the F-3 funding
    /// clock + fill accumulators (funding re-arms on the first trigger). Migratable — the OLD
    /// size for a β20 → β21 migration.
    LegacyB20,
    /// == 232: the β21 schema (live ca1c32f7). Upgrades in place, zero-filling `bad_debt`.
    /// Migratable — the OLD size for a β21 → β22 migration.
    LegacyB21,
    /// == 240: the β22 schema. Upgrades in place, zero-filling the appended trailing u64.
    /// Migratable — the OLD size for a β22 → β23 migration.
    LegacyB22,
    /// == 248: the β23 schema. Upgrades in place, zero-filling the escrow posture (NONE: the
    /// node co-signs no withdrawal until it proves a fresh posture). Migratable — the OLD size
    /// for a β23 → β24 migration.
    LegacyB23,
    /// == 272: the β24 schema. Upgrades in place, zero-filling the network-fee counter.
    /// Migratable — the OLD size for a β24 → β25 migration (which needs no withdrawal in flight:
    /// the pending-row rule changed with it).
    LegacyB24,
    /// == 280: the β25 schema. Already current — nothing to upgrade.
    AlreadyB25,
    /// `s<shard>_perp_manifest.sealed` with plaintext == `PERP_MANIFEST_V1_PLAIN_LEN`: the
    /// incremental store's manifest v1, which carries the current PerpMeta inline. The export
    /// reads meta, log and every chunk through it (verified against the manifest), so this is
    /// the meta carrier of the shard and any legacy meta file beside it is ignored.
    ManifestV1,
    /// Any other length, an unreadable header, or a size that doesn't reconcile with the
    /// file. The current enclave load HARD-FAILS this (AC-CHUNK3-3) — so promoting a node
    /// in this state would strand it. STOP before the point of no return.
    Unknown,
}

#[derive(Debug, Clone)]
pub struct MetaSchemaFinding {
    pub file: String,
    /// Exact plaintext length read from the sealed header, or None if unreadable /
    /// not reconcilable with the file size.
    pub payload_len: Option<u64>,
    pub schema: MetaSchema,
}

impl CapacityReport {
    pub fn ok(&self) -> bool {
        self.checks.iter().all(|c| c.ok)
    }
}

/// Classify a sealed filename to the shard it belongs to (perp-state files only).
/// `s0_perp_bindings_40.sealed` → Some(0). Non-perp files → None.
fn perp_shard_of(name: &str) -> Option<u32> {
    let rest = name.strip_prefix('s')?;
    if !name.contains("_perp_") {
        return None;
    }
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u32>().ok()
}

/// AC-E1-3: read the EXACT plaintext length of a sealed blob from its header
/// (`sgx_aes_gcm_data_t.payload_size`, u32 LE at offset 528) WITHOUT unsealing.
/// Returns None if the file is too short, unreadable, or the value doesn't
/// reconcile with the file size (a wrong offset / corrupt header). Read-only.
fn read_sealed_payload_len(path: &Path) -> Option<u64> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path).ok()?;
    let file_len = f.metadata().ok()?.len();
    if file_len < limits::SEALED_PAYLOAD_SIZE_OFFSET + 4 {
        return None; // too short to hold the payload_size field
    }
    let read_u32 = |f: &mut std::fs::File, off: u64| -> Option<u64> {
        f.seek(SeekFrom::Start(off)).ok()?;
        let mut b = [0u8; 4];
        f.read_exact(&mut b).ok()?;
        Some(u32::from_le_bytes(b) as u64)
    };
    // The PLAINTEXT length (the PerpMeta struct) is the encrypted-text length, which SGX
    // stores as `plain_text_offset` — NOT `payload_size`, which also counts the β18 section
    // stamp carried as AAD (see the const docs; this is what false-STOPped a live migration).
    let plaintext_len = read_u32(&mut f, limits::PLAIN_TEXT_OFFSET)?;
    let payload_size = read_u32(&mut f, limits::SEALED_PAYLOAD_SIZE_OFFSET)?;
    // payload_size = plaintext + AAD; the AAD is 0 (legacy) or a small section stamp. A value
    // that is smaller than the plaintext, or an implausibly large AAD, means the offsets are
    // not a trustworthy sealed header → STOP (fail-safe).
    let aad = payload_size.checked_sub(plaintext_len)?;
    if aad > limits::SEAL_SECTION_STAMP_MAX {
        return None;
    }
    // Self-check: file_size − payload_size must be the fixed sealed-header overhead (stamp
    // -independent, since the stamp lives inside payload_size). If not, the read is not a
    // trustworthy header.
    match file_len.checked_sub(payload_size) {
        Some(oh) if (limits::SEAL_HEADER_MIN..=limits::SEAL_HEADER_MAX).contains(&oh) => {
            Some(plaintext_len)
        }
        _ => None,
    }
}

/// Classify a perp-meta plaintext length against the frozen β7/β8 golden sizes.
fn classify_perp_meta(payload_len: Option<u64>) -> MetaSchema {
    match payload_len {
        Some(limits::PERP_META_LEGACY_B7_LEN) => MetaSchema::LegacyB7,
        Some(limits::PERP_META_B8_LEN) => MetaSchema::LegacyB8,
        Some(limits::PERP_META_B9_LEN) => MetaSchema::LegacyB9,
        Some(limits::PERP_META_B10_LEN) => MetaSchema::LegacyB10,
        Some(limits::PERP_META_B12_LEN) => MetaSchema::LegacyB12,
        Some(limits::PERP_META_B14_LEN) => MetaSchema::LegacyB14,
        Some(limits::PERP_META_B15_LEN) => MetaSchema::LegacyB15,
        Some(limits::PERP_META_B16_LEN) => MetaSchema::LegacyB16,
        Some(limits::PERP_META_B17_LEN) => MetaSchema::LegacyB17,
        Some(limits::PERP_META_B18_LEN) => MetaSchema::LegacyB18,
        Some(limits::PERP_META_B19_LEN) => MetaSchema::LegacyB19,
        Some(limits::PERP_META_B20_LEN) => MetaSchema::LegacyB20,
        Some(limits::PERP_META_B21_LEN) => MetaSchema::LegacyB21,
        Some(limits::PERP_META_B22_LEN) => MetaSchema::LegacyB22,
        Some(limits::PERP_META_B23_LEN) => MetaSchema::LegacyB23,
        Some(limits::PERP_META_B24_LEN) => MetaSchema::LegacyB24,
        Some(limits::PERP_META_B25_LEN) => MetaSchema::AlreadyB25,
        _ => MetaSchema::Unknown,
    }
}

/// True for a `s<shard>_perp_meta.sealed` section file.
fn is_perp_meta_file(name: &str) -> bool {
    name.starts_with('s') && name.ends_with("_perp_meta.sealed")
}

/// The shard of `s<shard>_perp_manifest.sealed` (digits only), else None.
pub fn manifest_shard(name: &str) -> Option<u32> {
    let digits = name
        .strip_prefix('s')?
        .strip_suffix("_perp_manifest.sealed")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// The incremental store's section that the legacy layout sealed as ONE record (`single` in the
/// enclave's `kPerpStateSections`): its slot is `s<sh>_perp_vaults_0.a.sealed`, its logical name
/// `s<sh>_perp_vaults.sealed`.
const STORE_SINGLE_SECTIONS: &[&str] = &["perp_vaults"];

/// The LOGICAL state names a file on disk stands for (the enclave's `psm_logical_name`, the names
/// the Path-A composite carries):
/// - a store slot `s<sh>_<base>_<idx>.a.sealed` / `.b.sealed` → `s<sh>_<base>_<idx>.sealed`
///   (`s<sh>_<base>.sealed` for a single-record section);
/// - the store manifest `s<sh>_perp_manifest.sealed` → `s<sh>_perp_meta.sealed` and
///   `s<sh>_perp_log.sealed`, which it carries inline;
/// - anything else → itself.
pub fn logical_names(name: &str) -> Vec<String> {
    if let Some(sh) = manifest_shard(name) {
        return vec![
            format!("s{sh}_perp_meta.sealed"),
            format!("s{sh}_perp_log.sealed"),
        ];
    }
    let stem = name
        .strip_suffix(".a.sealed")
        .or_else(|| name.strip_suffix(".b.sealed"));
    if let (Some(stem), Some(_)) = (stem, perp_shard_of(name)) {
        // `s<sh>_<base>_<idx>`: the index is the digits after the last '_'
        if let Some((head, idx)) = stem.rsplit_once('_') {
            if !idx.is_empty() && idx.bytes().all(|b| b.is_ascii_digit()) {
                if let Some((sh, base)) = head.split_once('_') {
                    if STORE_SINGLE_SECTIONS.contains(&base) {
                        return vec![format!("{sh}_{base}.sealed")];
                    }
                }
                return vec![format!("{stem}.sealed")];
            }
        }
    }
    vec![name.to_string()]
}

/// The logical state of a directory listing: every name mapped through [`logical_names`], once.
pub fn logical_set<'a>(
    names: impl IntoIterator<Item = &'a String>,
) -> std::collections::BTreeSet<String> {
    names.into_iter().flat_map(|n| logical_names(n)).collect()
}

/// Classify a store manifest by its exact plaintext length.
fn classify_manifest(payload_len: Option<u64>) -> MetaSchema {
    match payload_len {
        Some(
            limits::PERP_MANIFEST_V1_PLAIN_LEN
            | limits::PERP_MANIFEST_V1_PREV_PLAIN_LEN
            | limits::PERP_MANIFEST_V1_PREV2_PLAIN_LEN
            | limits::PERP_MANIFEST_V1_PREV3_PLAIN_LEN
            | limits::PERP_MANIFEST_V1_PREV4_PLAIN_LEN
            | limits::PERP_MANIFEST_V1_PREV5_PLAIN_LEN,
        ) => MetaSchema::ManifestV1,
        _ => MetaSchema::Unknown,
    }
}

/// Walk `accounts_dir`, tally sealed state, and run every capacity check.
/// Read-only; touches nothing.
pub fn assess_accounts_dir(accounts_dir: &Path) -> Result<CapacityReport> {
    let mut total_sealed_bytes: u64 = 0;
    let mut physical_files: u64 = 0;
    let mut perp_meta_findings: Vec<MetaSchemaFinding> = Vec::new();
    // (name, size, path) of every sealed migration input on disk
    let mut files: Vec<(String, u64, std::path::PathBuf)> = Vec::new();

    let entries = std::fs::read_dir(accounts_dir)
        .with_context(|| format!("read accounts dir {}", accounts_dir.display()))?;
    for entry in entries {
        let entry = entry?;
        let meta = entry.metadata()?;
        if !meta.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        // Count every sealed migration input: *.sealed section files plus the
        // account-pool *.account files (the migration reseals each).
        if !(name.ends_with(".sealed") || name.ends_with(".account")) {
            continue;
        }
        physical_files = physical_files.saturating_add(1);
        total_sealed_bytes = total_sealed_bytes.saturating_add(meta.len());
        files.push((name, meta.len(), entry.path()));
    }
    // A shard with a store manifest: the manifest is its only authority (the enclave ignores
    // legacy names beside it), so it is the meta carrier and a leftover legacy meta is not read.
    let manifest_shards: std::collections::BTreeSet<u32> = files
        .iter()
        .filter_map(|(n, _, _)| manifest_shard(n))
        .collect();
    // Payload carriers: one per logical chunk (the larger of its slots: both hold a chunk of
    // the same plaintext length, only one is referenced), one per manifest (meta + log inline),
    // one per other file. Two slots on disk would otherwise double the estimate.
    let mut carriers: BTreeMap<String, u64> = BTreeMap::new();
    for (name, len, path) in &files {
        if manifest_shard(name).is_some() {
            let payload_len = read_sealed_payload_len(path);
            perp_meta_findings.push(MetaSchemaFinding {
                file: name.clone(),
                payload_len,
                schema: classify_manifest(payload_len),
            });
            carriers.insert(name.clone(), *len);
            continue;
        }
        // AC-E1-3: classify each perp-meta section by its exact plaintext length.
        if is_perp_meta_file(name)
            && !perp_shard_of(name).is_some_and(|sh| manifest_shards.contains(&sh))
        {
            let payload_len = read_sealed_payload_len(path);
            perp_meta_findings.push(MetaSchemaFinding {
                file: name.clone(),
                payload_len,
                schema: classify_perp_meta(payload_len),
            });
        }
        for l in logical_names(name) {
            let c = carriers.entry(l).or_insert(0);
            *c = (*c).max(*len);
        }
    }
    let logical = logical_set(files.iter().map(|(n, _, _)| n));
    let total_files = logical.len() as u64;
    let mut perp_files_by_shard: BTreeMap<u32, u64> = BTreeMap::new();
    for l in &logical {
        if let Some(shard) = perp_shard_of(l) {
            let c = perp_files_by_shard.entry(shard).or_insert(0);
            *c = c.saturating_add(1);
        }
    }
    // Sort for deterministic output (multi-shard nodes).
    perp_meta_findings.sort_by(|a, b| a.file.cmp(&b.file));
    let unmigratable_metas = perp_meta_findings
        .iter()
        .filter(|f| f.schema == MetaSchema::Unknown)
        .count() as u64;

    let carrier_bytes = carriers.values().fold(0u64, |a, b| a.saturating_add(*b));
    let overhead = (carriers.len() as u64).saturating_mul(limits::SEAL_OVERHEAD_BYTES);
    // Conservative: never claim the plaintext is *smaller* than a floor of 0,
    // and if overhead somehow exceeds sealed bytes, fall back to sealed bytes.
    let est_payload_bytes = carrier_bytes.saturating_sub(overhead).max(
        // guard: if subtraction underflowed to 0 on a real (non-empty) state,
        // use sealed bytes as the conservative upper bound.
        if carrier_bytes > 0 && carrier_bytes <= overhead {
            carrier_bytes
        } else {
            0
        },
    );
    let est_heap_peak_bytes = est_payload_bytes.saturating_mul(limits::HEAP_PEAK_FACTOR);

    let max_perp_per_shard = perp_files_by_shard.values().copied().max().unwrap_or(0);

    let checks = vec![
        CapacityCheck::new(
            "export ciphertext buffer (payload bytes)",
            est_payload_bytes,
            limits::EXPORT_CIPHER_BUF_BYTES,
            "B",
        ),
        CapacityCheck::new(
            "enclave heap (export PEAK ≈ 3× payload)",
            est_heap_peak_bytes,
            limits::ENCLAVE_HEAP_MAX_BYTES,
            "B",
        ),
        CapacityCheck::new(
            "migration manifest (total resealed files)",
            total_files,
            limits::MANIFEST_MAX_FILES,
            "files",
        ),
        CapacityCheck::new(
            "perp-state files per shard (max shard)",
            max_perp_per_shard,
            limits::PERP_STATE_MAX_FILES_PER_SHARD,
            "files",
        ),
        // AC-E1-3: any perp-meta of an unrecognized schema (not β7-88 / β8-120 / β9-128
        // / β10-136) would HARD-FAIL the current load (AC-CHUNK3-3) and strand the
        // promoted node. Must be 0 before the ceremony.
        CapacityCheck::new(
            "perp-meta schema (β3.2a): non-migratable metas",
            unmigratable_metas,
            0,
            "files",
        ),
    ];

    Ok(CapacityReport {
        total_sealed_bytes,
        total_files,
        physical_files,
        est_payload_bytes,
        est_heap_peak_bytes,
        perp_files_by_shard,
        checks,
        perp_meta_findings,
    })
}

fn mib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

/// Human-readable table for the operator. Breaching rows are marked FAIL.
pub fn render(report: &CapacityReport) -> String {
    let mut out = String::new();
    out.push_str("Path A migration — pre-flight capacity check (REQ-β4.2)\n");
    out.push_str(&format!(
        "  sealed state: {} logical files ({} on disk), {:.2} MiB on disk (≈ {:.2} MiB payload, \
         {:.2} MiB export peak)\n",
        report.total_files,
        report.physical_files,
        mib(report.total_sealed_bytes),
        mib(report.est_payload_bytes),
        mib(report.est_heap_peak_bytes),
    ));
    if !report.perp_files_by_shard.is_empty() {
        let shards: Vec<String> = report
            .perp_files_by_shard
            .iter()
            .map(|(s, n)| format!("shard {s}: {n}"))
            .collect();
        out.push_str(&format!(
            "  perp-state files by shard: {}\n",
            shards.join(", ")
        ));
    }
    // AC-E1-3: perp-meta schema verdict per shard (the β3.2a migration surface).
    if report.perp_meta_findings.is_empty() {
        out.push_str(
            "  perp-meta schema: no s*_perp_meta.sealed present (fresh / no perp state)\n",
        );
    } else {
        for f in &report.perp_meta_findings {
            let verdict = match f.schema {
                MetaSchema::LegacyB7 => "β7 (88B) → migratable: current load upgrades it in place",
                MetaSchema::LegacyB8 => "β8 (120B) → migratable: current load upgrades it in place",
                MetaSchema::LegacyB9 => {
                    "β9 (128B) → migratable: load zero-fills baseline_epoch (LEGACY_B9)"
                }
                MetaSchema::LegacyB10 => {
                    "β10/β11 (136B) → migratable: β12 load zero-fills reserves_ledger_floor (LEGACY_B10)"
                }
                MetaSchema::LegacyB12 => {
                    "β12/β13 (144B) → migratable: β14 load zero-fills spv_deposits_mandatory_from (LEGACY_B12)"
                }
                MetaSchema::LegacyB14 => "β14 (152B) → upgrades to β17 (184B): zero-fills base_projection_confirmed_epoch, which HALTS publishing until a Base projection is confirmed, plus the attested clock and the publisher RESTRICT mask",
                MetaSchema::LegacyB15 => "β15 (160B) → upgrades to β17 (184B): zero-fills the attested clock (the migrated enclave starts with NO verified time) and the publisher RESTRICT mask. Inert while no publishers are anchored; the split halt reads a zero clock as NOT FRESH the moment they are",
                MetaSchema::LegacyB16 => "β16 (176B) → upgrades to β17 (184B): zero-fills price_publisher_disabled_mask, so no publisher inherits a RESTRICT nobody re-authorised",
                MetaSchema::LegacyB17 => "β17 (184B) → upgrades to β18 (192B): zero-fills save_seq, so the first β18 save writes 1 and stamps every sealed section; the torn-set check is disarmed until then because no section carries a stamp",
                MetaSchema::LegacyB18 => "β18 (192B) → upgrades to GAP B (200B): zero-fills withdrawal_sequence_high_water + pending_withdrawal_count (the high-water starts at 0, correct for a cluster with no reserved withdrawals in flight)",
                MetaSchema::LegacyB19 => "GAP B (200B) → upgrades to β20 (208B): zero-fills pending_row_semantics; the first save writes the current rule",
                MetaSchema::LegacyB20 => "β20 (208B) → upgrades to β21 (232B): zero-fills the F-3 funding clock + fill accumulators; funding re-arms on the first trigger",
                MetaSchema::LegacyB21 => "β21 (232B) → upgrades to β22 (240B): zero-fills bad_debt (no shortfall booked yet)",
                MetaSchema::LegacyB22 => "β22 (240B) → upgrades to β23 (248B): zero-fills the appended trailing u64",
                MetaSchema::LegacyB23 => "β23 (248B) → upgrades to β24 (272B): zero-fills the escrow posture; the node co-signs no withdrawal until it proves a fresh one",
                MetaSchema::LegacyB24 => "β24 (272B) → upgrades to β25 (280B): zero-fills the network-fee counter; needs no withdrawal in flight",
                MetaSchema::AlreadyB25 => "β25 (280B) → already current schema (no-op)",
                MetaSchema::ManifestV1 => "incremental-store manifest v1 (15066B, or 15040B / 15032B / 15008B / 14944B / 14356B from earlier builds) → meta carrier; PerpMeta and the log ride inline, the export reads them through it",
                MetaSchema::Unknown => {
                    "UNKNOWN size → NON-migratable — current load HARD-FAILS (STOP)"
                }
            };
            let len_s = match f.payload_len {
                Some(n) => format!("{n}B"),
                None => "unreadable".to_string(),
            };
            out.push_str(&format!(
                "  perp-meta {}: {} — {}\n",
                f.file, len_s, verdict
            ));
        }
    }
    out.push_str("  ┌─ checks ────────────────────────────────────────────────────┐\n");
    for c in &report.checks {
        let (usage_s, limit_s) = if c.unit == "B" {
            (
                format!("{:.2} MiB", mib(c.usage)),
                format!("{:.0} MiB", mib(c.limit)),
            )
        } else {
            (
                format!("{} {}", c.usage, c.unit),
                format!("{} {}", c.limit, c.unit),
            )
        };
        out.push_str(&format!(
            "  {:<4} {:<44} {} / {}  (margin {:.2}×)\n",
            if c.ok { "OK" } else { "FAIL" },
            c.axis,
            usage_s,
            limit_s,
            c.margin(),
        ));
    }
    out.push_str("  └─────────────────────────────────────────────────────────────┘\n");
    if report.ok() {
        out.push_str("  VERDICT: capacity OK — safe to proceed to the dry-run rehearsal.\n");
    } else {
        out.push_str(
            "  VERDICT: STOP — state exceeds a migration capacity limit. This state \
             CANNOT be Path-A-migrated by this enclave. Do NOT start the ceremony.\n",
        );
    }
    out
}

/// Assess + render + gate. Returns Err (for a non-zero exit) if any limit is
/// breached — the migration must NOT proceed.
pub fn assess_and_gate(accounts_dir: &Path) -> Result<CapacityReport> {
    let report = assess_accounts_dir(accounts_dir)?;
    print!("{}", render(&report));
    if !report.ok() {
        anyhow::bail!(
            "pre-flight capacity check FAILED — {} of {} limits breached; migration blocked",
            report.checks.iter().filter(|c| !c.ok).count(),
            report.checks.len(),
        );
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn write_file(dir: &Path, name: &str, bytes: usize) {
        let mut f = std::fs::File::create(dir.join(name)).unwrap();
        f.write_all(&vec![0u8; bytes]).unwrap();
    }

    /// Write a fake sealed blob modelling `sgx_sealed_data_t`: a fixed 560-byte header
    /// then a payload of `plaintext_len + aad`. The ENCRYPTED-text length (`plaintext_len`,
    /// the PerpMeta struct) is planted at `plain_text_offset` (512); `aad` (0 = legacy
    /// unstamped, 16 = a β18+ section stamp) makes `payload_size` (528) = plaintext + aad.
    /// read_sealed_payload_len must return the PLAINTEXT, not payload_size.
    fn write_sealed_meta_aad(dir: &Path, name: &str, plaintext_len: u64, aad: u64) {
        let payload_size = plaintext_len + aad;
        let overhead = 560u64; // key_request 512 + plain_text_offset 4 + reserved 12 + payload_size 4 + reserved 12 + tag 16
        let total = (overhead + payload_size) as usize;
        let mut bytes = vec![0u8; total];
        let pto = limits::PLAIN_TEXT_OFFSET as usize;
        bytes[pto..pto + 4].copy_from_slice(&(plaintext_len as u32).to_le_bytes());
        let off = limits::SEALED_PAYLOAD_SIZE_OFFSET as usize;
        bytes[off..off + 4].copy_from_slice(&(payload_size as u32).to_le_bytes());
        std::fs::File::create(dir.join(name))
            .unwrap()
            .write_all(&bytes)
            .unwrap();
    }

    /// A legacy (pre-β18) UNSTAMPED section: payload_size == plaintext (aad = 0).
    fn write_sealed_meta(dir: &Path, name: &str, plaintext_len: u64) {
        write_sealed_meta_aad(dir, name, plaintext_len, 0);
    }

    fn meta_check(r: &CapacityReport) -> &CapacityCheck {
        r.checks
            .iter()
            .find(|c| c.axis.contains("perp-meta schema"))
            .unwrap()
    }

    #[test]
    fn perp_meta_legacy_b7_is_migratable() {
        // AC-E1-3: node about to migrate carries an 88-byte β7 meta → OK.
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_file(d, "signer_list.sealed", 2256);
        write_sealed_meta(d, "s0_perp_meta.sealed", limits::PERP_META_LEGACY_B7_LEN);
        write_file(d, "s0_perp_users_0.sealed", 20560);
        let r = assess_accounts_dir(d).unwrap();
        assert!(r.ok(), "legacy β7 meta must pass: {}", render(&r));
        assert_eq!(r.perp_meta_findings.len(), 1);
        assert_eq!(r.perp_meta_findings[0].schema, MetaSchema::LegacyB7);
        assert_eq!(r.perp_meta_findings[0].payload_len, Some(88));
        assert!(meta_check(&r).ok);
    }

    #[test]
    fn perp_meta_already_b8_is_ok() {
        // A 120-byte β8 meta (re-run after migration, or fresh β8) is not a blocker.
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_sealed_meta(d, "s0_perp_meta.sealed", limits::PERP_META_B8_LEN);
        let r = assess_accounts_dir(d).unwrap();
        assert!(r.ok(), "β8 meta must pass: {}", render(&r));
        assert_eq!(r.perp_meta_findings[0].schema, MetaSchema::LegacyB8);
        assert!(meta_check(&r).ok);
    }

    #[test]
    fn perp_meta_b9_is_migratable() {
        // #131 AC-BASE-3″: a node about to migrate β9→β10 carries a 128-byte β9 meta →
        // migratable (β10's LEGACY_B9 load zero-fills baseline_epoch). Must NOT STOP.
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_file(d, "signer_list.sealed", 2256);
        write_sealed_meta(d, "s0_perp_meta.sealed", limits::PERP_META_B9_LEN);
        write_file(d, "s0_perp_users_0.sealed", 20560);
        let r = assess_accounts_dir(d).unwrap();
        assert!(
            r.ok(),
            "β9 meta must pass (β9→β10 migratable): {}",
            render(&r)
        );
        assert_eq!(r.perp_meta_findings[0].schema, MetaSchema::LegacyB9);
        assert_eq!(r.perp_meta_findings[0].payload_len, Some(128));
        assert!(meta_check(&r).ok);
    }

    #[test]
    fn perp_meta_b10_is_migratable() {
        // A 136-byte β10/β11 meta is the OLD size for a β11→β12 (P2-c) migration: the β12
        // load zero-fills reserves_ledger_floor. Migratable, not a blocker.
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_sealed_meta(d, "s0_perp_meta.sealed", limits::PERP_META_B10_LEN);
        let r = assess_accounts_dir(d).unwrap();
        assert!(r.ok(), "β10 meta must pass (migratable): {}", render(&r));
        assert_eq!(r.perp_meta_findings[0].schema, MetaSchema::LegacyB10);
        assert!(meta_check(&r).ok);
    }

    #[test]
    fn perp_meta_b12_is_migratable_not_already_current() {
        // 144 bytes is what the LIVE β13 cluster seals. Before P3 it was the current
        // schema; from β14 it is the OLD one. The preflight must call it migratable —
        // reporting "already current (no-op)" would tell the operator a β13→β14 ceremony
        // has nothing to carry, which is exactly backwards.
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_sealed_meta(d, "s0_perp_meta.sealed", limits::PERP_META_B12_LEN);
        let r = assess_accounts_dir(d).unwrap();
        assert!(r.ok(), "β12/β13 meta must pass: {}", render(&r));
        assert_eq!(r.perp_meta_findings[0].schema, MetaSchema::LegacyB12);
        assert!(meta_check(&r).ok);
    }

    #[test]
    fn perp_meta_already_b14_is_ok() {
        // A 152-byte β14 meta (already current, or a re-run after the migration) is not a
        // blocker.
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_sealed_meta(d, "s0_perp_meta.sealed", limits::PERP_META_B14_LEN);
        let r = assess_accounts_dir(d).unwrap();
        assert!(r.ok(), "β14 meta must pass: {}", render(&r));
        assert_eq!(r.perp_meta_findings[0].schema, MetaSchema::LegacyB14);
        assert!(meta_check(&r).ok);
    }

    /// The constants are pinned to LITERALS here, not to themselves.
    ///
    /// Found by probing: every other schema test writes its fixture with the same constant
    /// it then asserts on, so changing `PERP_META_B17_LEN` from 184 to 192 left the whole
    /// suite green. That is the tautological fixture — the test agrees with the code
    /// because both read one value, and neither is tied to the enclave.
    ///
    /// The authoritative source is `perp_meta_schema.h`'s static_asserts, and
    /// `scripts/check-meta-sizes-vs-enclave.sh` is what actually compares against them.
    /// This test cannot reach the enclave header, so it does the one thing it can: make a
    /// silent edit to a mirrored constant fail without running that script.
    #[test]
    fn the_mirrored_meta_sizes_are_the_enclave_numbers() {
        assert_eq!(limits::PERP_META_LEGACY_B7_LEN, 88);
        assert_eq!(limits::PERP_META_B8_LEN, 120);
        assert_eq!(limits::PERP_META_B9_LEN, 128);
        assert_eq!(limits::PERP_META_B10_LEN, 136);
        assert_eq!(limits::PERP_META_B12_LEN, 144);
        assert_eq!(limits::PERP_META_B14_LEN, 152);
        assert_eq!(limits::PERP_META_B15_LEN, 160);
        assert_eq!(limits::PERP_META_B16_LEN, 176);
        assert_eq!(limits::PERP_META_B17_LEN, 184);
        assert_eq!(limits::PERP_META_B18_LEN, 192);
        assert_eq!(limits::PERP_META_B19_LEN, 200);
        assert_eq!(limits::PERP_META_B20_LEN, 208);
        assert_eq!(limits::PERP_META_B21_LEN, 232);
        assert_eq!(limits::PERP_META_B22_LEN, 240);
        assert_eq!(limits::PERP_META_B23_LEN, 248);
        assert_eq!(limits::PERP_META_B24_LEN, 272);
        assert_eq!(limits::PERP_META_B25_LEN, 280);
        assert_eq!(limits::PERP_MANIFEST_V1_PLAIN_LEN, 15066);
        assert_eq!(limits::PERP_MANIFEST_V1_PREV_PLAIN_LEN, 15040);
        assert_eq!(limits::PERP_MANIFEST_V1_PREV2_PLAIN_LEN, 15032);
        assert_eq!(limits::PERP_MANIFEST_V1_PREV3_PLAIN_LEN, 15008);
        assert_eq!(limits::PERP_MANIFEST_V1_PREV4_PLAIN_LEN, 14944);
        assert_eq!(limits::PERP_MANIFEST_V1_PREV5_PLAIN_LEN, 14356);
        // The manifest lengths only grow (strictly increasing). They are NOT 8-aligned: the
        // manifest is a packed record (14356 % 8 == 4), so alignment is not checked here.
        let man = [
            limits::PERP_MANIFEST_V1_PREV5_PLAIN_LEN,
            limits::PERP_MANIFEST_V1_PREV4_PLAIN_LEN,
            limits::PERP_MANIFEST_V1_PREV3_PLAIN_LEN,
            limits::PERP_MANIFEST_V1_PREV2_PLAIN_LEN,
            limits::PERP_MANIFEST_V1_PREV_PLAIN_LEN,
            limits::PERP_MANIFEST_V1_PLAIN_LEN,
        ];
        for w in man.windows(2) {
            assert!(
                w[1] > w[0],
                "manifest sizes must increase: {} then {}",
                w[0],
                w[1]
            );
        }
        // Each bump appends whole u64 fields, so the sizes must be strictly increasing and
        // 8-aligned. A new entry that breaks either is a transcription error, not a schema.
        let all = [
            limits::PERP_META_LEGACY_B7_LEN,
            limits::PERP_META_B8_LEN,
            limits::PERP_META_B9_LEN,
            limits::PERP_META_B10_LEN,
            limits::PERP_META_B12_LEN,
            limits::PERP_META_B14_LEN,
            limits::PERP_META_B15_LEN,
            limits::PERP_META_B16_LEN,
            limits::PERP_META_B17_LEN,
            limits::PERP_META_B18_LEN,
            limits::PERP_META_B19_LEN,
            limits::PERP_META_B20_LEN,
            limits::PERP_META_B21_LEN,
            limits::PERP_META_B22_LEN,
            limits::PERP_META_B23_LEN,
            limits::PERP_META_B24_LEN,
            limits::PERP_META_B25_LEN,
        ];
        for w in all.windows(2) {
            assert!(
                w[1] > w[0],
                "meta sizes must increase: {} then {}",
                w[0],
                w[1]
            );
        }
        for n in all {
            assert_eq!(n % 8, 0, "meta size {n} is not 8-aligned");
        }
    }

    #[test]
    fn perp_meta_b15_is_migratable_not_already_current() {
        // THE REGRESSION THIS FILE KEEPS HAVING. 160 bytes was "already current" until the
        // enclave grew the attested clock (β16) and the RESTRICT dial (β17). Classified as
        // current, the pre-flight tells the operator "no-op" about a migration that
        // actually zero-fills two fields — and this cluster's live meta is exactly 160.
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_sealed_meta(d, "s0_perp_meta.sealed", limits::PERP_META_B15_LEN);
        let r = assess_accounts_dir(d).unwrap();
        assert!(r.ok(), "β15 meta must pass: {}", render(&r));
        assert_eq!(r.perp_meta_findings[0].schema, MetaSchema::LegacyB15);
        assert!(meta_check(&r).ok);
        // The operator reads this line before authorising an irreversible ceremony, so
        // the two fields it zero-fills are named, not implied.
        let text = render(&r);
        assert!(text.contains("attested clock"), "rendered: {text}");
        assert!(text.contains("184B"), "rendered: {text}");
    }

    #[test]
    fn perp_meta_b16_is_migratable() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_sealed_meta(d, "s0_perp_meta.sealed", limits::PERP_META_B16_LEN);
        let r = assess_accounts_dir(d).unwrap();
        assert!(r.ok(), "β16 meta must pass: {}", render(&r));
        assert_eq!(r.perp_meta_findings[0].schema, MetaSchema::LegacyB16);
    }

    /// β18 must now read as MIGRATABLE, not current — GAP B appended 8 bytes (high-water +
    /// pending count), so a 192-byte record is the OLD size for a β18 → GAP B migration.
    /// Left as "already current" it would clear a migration the GAP B enclave then upgrades.
    #[test]
    fn perp_meta_b18_is_now_a_legacy_upgrade() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_sealed_meta(d, "s0_perp_meta.sealed", limits::PERP_META_B18_LEN);
        let r = assess_accounts_dir(d).unwrap();
        assert!(r.ok(), "β18 meta must still be migratable: {}", render(&r));
        assert_eq!(r.perp_meta_findings[0].schema, MetaSchema::LegacyB18);
    }

    #[test]
    fn perp_meta_already_b25_is_the_no_op() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_sealed_meta(d, "s0_perp_meta.sealed", limits::PERP_META_B25_LEN);
        let r = assess_accounts_dir(d).unwrap();
        assert!(r.ok(), "β25 meta must pass: {}", render(&r));
        assert_eq!(r.perp_meta_findings[0].schema, MetaSchema::AlreadyB25);
        assert!(render(&r).contains("no-op"));
    }

    /// The live schema before the fee counter must stay migratable (the OLD side of the bump).
    #[test]
    fn perp_meta_b24_is_migratable() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_sealed_meta(d, "s0_perp_meta.sealed", limits::PERP_META_B24_LEN);
        let r = assess_accounts_dir(d).unwrap();
        assert!(r.ok(), "β24 meta must be migratable: {}", render(&r));
        assert_eq!(r.perp_meta_findings[0].schema, MetaSchema::LegacyB24);
    }

    /// The live schema before the escrow posture must stay migratable (the OLD side of the bump).
    #[test]
    fn perp_meta_b23_is_migratable() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_sealed_meta(d, "s0_perp_meta.sealed", limits::PERP_META_B23_LEN);
        let r = assess_accounts_dir(d).unwrap();
        assert!(r.ok(), "β23 meta must be migratable: {}", render(&r));
        assert_eq!(r.perp_meta_findings[0].schema, MetaSchema::LegacyB23);
    }

    /// The live β22 meta (240B) is the OLD side of the β23
    /// migration: migratable, not current and not unknown.
    #[test]
    fn perp_meta_b22_is_migratable_to_b23() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_sealed_meta(d, "s0_perp_meta.sealed", limits::PERP_META_B22_LEN);
        let r = assess_accounts_dir(d).unwrap();
        assert!(r.ok(), "β22 meta must be migratable: {}", render(&r));
        assert_eq!(r.perp_meta_findings[0].schema, MetaSchema::LegacyB22);
        assert!(render(&r).contains("upgrades to β23"));
    }

    /// The LIVE cluster's meta since ca1c32f7 (β21, 232B) is the OLD side of the β22
    /// migration: migratable, not current and not unknown.
    #[test]
    fn perp_meta_b21_is_migratable_to_b22() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_sealed_meta(d, "s0_perp_meta.sealed", limits::PERP_META_B21_LEN);
        let r = assess_accounts_dir(d).unwrap();
        assert!(r.ok(), "β21 meta must be migratable: {}", render(&r));
        assert_eq!(r.perp_meta_findings[0].schema, MetaSchema::LegacyB21);
        assert!(render(&r).contains("upgrades to β22"));
    }

    /// The LIVE cluster's meta since 1646a12a (β20, 208B) is the OLD side of the F-3
    /// migration: migratable, not current and not unknown.
    #[test]
    fn perp_meta_b20_is_migratable_to_b21() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_sealed_meta(d, "s0_perp_meta.sealed", limits::PERP_META_B20_LEN);
        let r = assess_accounts_dir(d).unwrap();
        assert!(r.ok(), "β20 meta must be migratable: {}", render(&r));
        assert_eq!(r.perp_meta_findings[0].schema, MetaSchema::LegacyB20);
        assert!(render(&r).contains("upgrades to β21"));
    }

    /// The LIVE cluster's meta (GAP B, 200B) is the OLD side of the next migration: it must
    /// read as migratable, not as current and not as unknown.
    #[test]
    fn perp_meta_gapb_is_migratable_to_b20() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_sealed_meta(d, "s0_perp_meta.sealed", limits::PERP_META_B19_LEN);
        let r = assess_accounts_dir(d).unwrap();
        assert!(r.ok(), "GAP B meta must be migratable: {}", render(&r));
        assert_eq!(r.perp_meta_findings[0].schema, MetaSchema::LegacyB19);
        assert!(render(&r).contains("upgrades to β20"));
    }

    /// REGRESSION (the live false-STOP, 2026-10-22): a β18 section carries a 16-byte stamp
    /// as AAD, so its sealed payload_size reads 208 while the PLAINTEXT is 192. The pre-flight
    /// must classify by the plaintext (192 → B18, migratable), NOT by payload_size (208 →
    /// Unknown → STOP). This models a stamped section; the old helper modelled only unstamped
    /// ones, which is exactly why the gap was invisible until a live GAP-B migration hit it.
    #[test]
    fn perp_meta_stamped_b18_reads_plaintext_not_payload_size() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        // plaintext 192 (b18) + 16-byte β18 stamp AAD → payload_size 208 on disk.
        write_sealed_meta_aad(d, "s0_perp_meta.sealed", limits::PERP_META_B18_LEN, 16);
        let r = assess_accounts_dir(d).unwrap();
        assert!(
            r.ok(),
            "a stamped b18 meta must be MIGRATABLE, not a false STOP: {}",
            render(&r)
        );
        assert_eq!(r.perp_meta_findings[0].schema, MetaSchema::LegacyB18);
        assert_eq!(
            r.perp_meta_findings[0].payload_len,
            Some(limits::PERP_META_B18_LEN)
        );
    }

    /// The live GAP-B schema, stamped: plaintext 200 + 16 AAD = 216 payload → LegacyB19
    /// (classified by plaintext; 216 is not a schema).
    #[test]
    fn perp_meta_stamped_gapb_reads_plaintext() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_sealed_meta_aad(d, "s0_perp_meta.sealed", limits::PERP_META_B19_LEN, 16);
        let r = assess_accounts_dir(d).unwrap();
        assert!(r.ok(), "a stamped GAP-B meta must pass: {}", render(&r));
        assert_eq!(r.perp_meta_findings[0].schema, MetaSchema::LegacyB19);
    }

    /// The β21 schema, stamped: plaintext 232 + 16 AAD = 248 payload → LegacyB21. 248 is now
    /// ALSO the β23 plaintext size, so this is the test that the classifier reads the plaintext
    /// length and not the payload: reading the payload would call this a current β23 meta.
    #[test]
    fn perp_meta_stamped_b21_reads_plaintext() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_sealed_meta_aad(d, "s0_perp_meta.sealed", limits::PERP_META_B21_LEN, 16);
        let r = assess_accounts_dir(d).unwrap();
        assert!(r.ok(), "a stamped β21 meta must pass: {}", render(&r));
        assert_eq!(r.perp_meta_findings[0].schema, MetaSchema::LegacyB21);
    }

    /// The live schema, stamped: plaintext 240 + 16 AAD = 256 payload → LegacyB22.
    #[test]
    fn perp_meta_stamped_b22_reads_plaintext() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_sealed_meta_aad(d, "s0_perp_meta.sealed", limits::PERP_META_B22_LEN, 16);
        let r = assess_accounts_dir(d).unwrap();
        assert!(r.ok(), "a stamped β22 meta must pass: {}", render(&r));
        assert_eq!(r.perp_meta_findings[0].schema, MetaSchema::LegacyB22);
    }

    /// The current schema, stamped: plaintext 280 + 16 AAD = 296 payload → AlreadyB25.
    #[test]
    fn perp_meta_stamped_b25_current_is_the_no_op() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_sealed_meta_aad(d, "s0_perp_meta.sealed", limits::PERP_META_B25_LEN, 16);
        let r = assess_accounts_dir(d).unwrap();
        assert!(r.ok(), "a stamped β25 meta must pass: {}", render(&r));
        assert_eq!(r.perp_meta_findings[0].schema, MetaSchema::AlreadyB25);
    }

    /// An implausibly large AAD (offsets that are not a real sealed header) must STOP.
    #[test]
    fn perp_meta_absurd_aad_is_unknown() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_sealed_meta_aad(d, "s0_perp_meta.sealed", limits::PERP_META_B18_LEN, 200);
        let r = assess_accounts_dir(d).unwrap();
        assert_eq!(r.perp_meta_findings[0].schema, MetaSchema::Unknown);
    }

    /// β17 must read as MIGRATABLE, not as current. Left as AlreadyB17 it would clear a
    /// migration that then loads a 184-byte record as a 192-byte one, and `save_seq` — the
    /// torn-set reference — would be whatever followed it in memory.
    #[test]
    fn perp_meta_b17_is_now_a_legacy_upgrade() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_sealed_meta(d, "s0_perp_meta.sealed", limits::PERP_META_B17_LEN);
        let r = assess_accounts_dir(d).unwrap();
        assert!(r.ok(), "β17 meta must still be migratable: {}", render(&r));
        assert_eq!(r.perp_meta_findings[0].schema, MetaSchema::LegacyB17);
        assert!(render(&r).contains("zero-fills save_seq"));
    }

    #[test]
    fn perp_meta_unknown_size_stops() {
        // A meta of an unrecognized plaintext size would HARD-FAIL the β8 load —
        // the pre-flight must STOP before the ceremony (AC-E1-3 / AC-CHUNK3-3).
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_sealed_meta(d, "s0_perp_meta.sealed", 96); // neither 88 nor 120
        let r = assess_accounts_dir(d).unwrap();
        assert!(!r.ok(), "unknown-schema meta must STOP");
        assert_eq!(r.perp_meta_findings[0].schema, MetaSchema::Unknown);
        let c = meta_check(&r);
        assert!(!c.ok);
        assert_eq!(c.usage, 1);
    }

    #[test]
    fn perp_meta_unreadable_header_stops() {
        // A file too short to hold the payload_size field → unreadable → Unknown.
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_file(d, "s0_perp_meta.sealed", 200); // < offset 528 + 4
        let r = assess_accounts_dir(d).unwrap();
        assert!(!r.ok(), "unreadable meta header must STOP");
        assert_eq!(r.perp_meta_findings[0].payload_len, None);
        assert_eq!(r.perp_meta_findings[0].schema, MetaSchema::Unknown);
    }

    #[test]
    fn perp_meta_multi_shard_all_legacy_ok() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_sealed_meta(d, "s0_perp_meta.sealed", 88);
        write_sealed_meta(d, "s3_perp_meta.sealed", 88);
        let r = assess_accounts_dir(d).unwrap();
        assert!(r.ok());
        assert_eq!(r.perp_meta_findings.len(), 2);
        assert!(r
            .perp_meta_findings
            .iter()
            .all(|f| f.schema == MetaSchema::LegacyB7));
        // deterministic order
        assert_eq!(r.perp_meta_findings[0].file, "s0_perp_meta.sealed");
        assert_eq!(r.perp_meta_findings[1].file, "s3_perp_meta.sealed");
    }

    #[test]
    fn no_perp_meta_is_not_a_failure() {
        // A fresh/side-car node with no perp state → no meta files → not a STOP.
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_file(d, "signer_list.sealed", 2256);
        let r = assess_accounts_dir(d).unwrap();
        assert!(r.ok());
        assert!(r.perp_meta_findings.is_empty());
        assert!(meta_check(&r).ok);
    }

    #[test]
    fn perp_shard_parsing() {
        assert_eq!(perp_shard_of("s0_perp_bindings_40.sealed"), Some(0));
        assert_eq!(perp_shard_of("s3_perp_users_1.sealed"), Some(3));
        assert_eq!(perp_shard_of("s0_perp_meta.sealed"), Some(0));
        assert_eq!(perp_shard_of("signer_list.sealed"), None);
        assert_eq!(perp_shard_of("0xabc.account"), None);
    }

    #[test]
    fn small_state_passes() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_file(d, "signer_list.sealed", 2256);
        write_file(d, "ecdh_identity.sealed", 680);
        write_file(d, "0xabc.account", 1200);
        for i in 0..5 {
            write_file(d, &format!("s0_perp_users_{i}.sealed"), 20560);
        }
        let r = assess_accounts_dir(d).unwrap();
        assert!(r.ok(), "small state should pass: {}", render(&r));
        assert_eq!(r.total_files, 8);
        assert_eq!(r.perp_files_by_shard.get(&0), Some(&5));
    }

    #[test]
    fn the_2026_07_27_state_would_stop_on_file_count() {
        // Reproduce the live failure shape: 179 files, ~10 MB. Even under the
        // NEW 16 MB buffer / 64 MB heap this must be caught — the file count
        // (179) is fine under 512, but per-shard perp count is the axis to
        // watch. Here we push perp-per-shard one OVER the cap to prove the STOP fires.
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_file(d, "signer_list.sealed", 2256);
        let over = limits::PERP_STATE_MAX_FILES_PER_SHARD + 1;
        for i in 0..over {
            write_file(d, &format!("s0_perp_bindings_{i}.sealed"), 60560);
        }
        let r = assess_accounts_dir(d).unwrap();
        assert!(!r.ok(), "over-cap per-shard state must STOP");
        let per_shard = r
            .checks
            .iter()
            .find(|c| c.axis.contains("per shard"))
            .unwrap();
        assert!(!per_shard.ok);
        assert_eq!(per_shard.usage, over);
    }

    #[test]
    fn oversize_bytes_stops_on_buffer_and_heap() {
        // A single shard with many full chunks → payload > 16 MB buffer.
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        // 300 files × 80 KB ≈ 24 MB sealed → payload > 16 MB, peak > 64 MB.
        // Spread across shards so per-shard stays under 200.
        for shard in 0..2u32 {
            for i in 0..150 {
                write_file(d, &format!("s{shard}_perp_users_{i}.sealed"), 81920);
            }
        }
        let r = assess_accounts_dir(d).unwrap();
        assert!(!r.ok());
        let buf = r.checks.iter().find(|c| c.axis.contains("buffer")).unwrap();
        assert!(!buf.ok, "payload should exceed the 16 MiB buffer");
        let heap = r.checks.iter().find(|c| c.axis.contains("heap")).unwrap();
        assert!(!heap.ok, "peak should exceed the 64 MiB heap");
    }

    // ── the incremental sealed-state store (enclave #275) ────────────────────

    /// The store's manifest seals PerpMeta + the log inline, with a 24-byte AAD
    /// (`psm_man_aad_t`).
    const MANIFEST_AAD: u64 = 24;

    /// A store-format shard as an upgraded enclave leaves it: the manifest, every chunk in its
    /// `.a` slot and, for `with_b` of them, a `.b` slot too; no legacy meta / log / chunk names.
    fn write_store_shard(d: &Path, shard: u32, chunks: u32, with_b: u32, chunk_bytes: usize) {
        write_sealed_meta_aad(
            d,
            &format!("s{shard}_perp_manifest.sealed"),
            limits::PERP_MANIFEST_V1_PLAIN_LEN,
            MANIFEST_AAD,
        );
        write_file(d, &format!("s{shard}_perp_vaults_0.a.sealed"), 2000);
        for i in 0..chunks {
            write_file(d, &format!("s{shard}_perp_users_{i}.a.sealed"), chunk_bytes);
            if i < with_b {
                write_file(d, &format!("s{shard}_perp_users_{i}.b.sealed"), chunk_bytes);
            }
        }
    }

    #[test]
    fn logical_names_follow_the_enclave_naming() {
        let one = |n: &str| logical_names(n);
        assert_eq!(
            one("s0_perp_users_3.a.sealed"),
            vec!["s0_perp_users_3.sealed"]
        );
        assert_eq!(
            one("s0_perp_users_3.b.sealed"),
            vec!["s0_perp_users_3.sealed"]
        );
        assert_eq!(
            one("s12_perp_pending_wd_2.b.sealed"),
            vec!["s12_perp_pending_wd_2.sealed"]
        );
        // the single-record section: slot carries an index, the logical name does not
        assert_eq!(
            one("s0_perp_vaults_0.a.sealed"),
            vec!["s0_perp_vaults.sealed"]
        );
        assert_eq!(
            one("s0_perp_manifest.sealed"),
            vec!["s0_perp_meta.sealed", "s0_perp_log.sealed"]
        );
        // legacy and non-state names are themselves
        for n in [
            "s0_perp_users_3.sealed",
            "s0_perp_meta.sealed",
            "signer_list.sealed",
            "0xabc.account",
            "other.a.sealed",
            "sx_perp_manifest.sealed",
        ] {
            assert_eq!(one(n), vec![n.to_string()], "{n}");
        }
    }

    #[test]
    fn a_store_manifest_is_the_meta_carrier() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_file(d, "signer_list.sealed", 2256);
        write_store_shard(d, 0, 4, 0, 20560);
        let r = assess_accounts_dir(d).unwrap();
        assert!(r.ok(), "a store-format shard must pass: {}", render(&r));
        assert_eq!(r.perp_meta_findings.len(), 1, "{:?}", r.perp_meta_findings);
        assert_eq!(r.perp_meta_findings[0].file, "s0_perp_manifest.sealed");
        assert_eq!(r.perp_meta_findings[0].schema, MetaSchema::ManifestV1);
        assert_eq!(
            r.perp_meta_findings[0].payload_len,
            Some(limits::PERP_MANIFEST_V1_PLAIN_LEN)
        );
        assert!(render(&r).contains("meta carrier"));
        assert!(!render(&r).contains("fresh / no perp state"));
    }

    #[test]
    fn a_manifest_saved_by_an_earlier_build_is_the_meta_carrier_too() {
        // 15040: log snapshot v7, meta B25. 15032: meta B24. 15008: meta B23. 14944: refusal
        // record v6. 14356: before the record.
        for (len, want) in [
            (limits::PERP_MANIFEST_V1_PREV_PLAIN_LEN, 15040),
            (limits::PERP_MANIFEST_V1_PREV2_PLAIN_LEN, 15032),
            (limits::PERP_MANIFEST_V1_PREV3_PLAIN_LEN, 15008),
            (limits::PERP_MANIFEST_V1_PREV4_PLAIN_LEN, 14944),
            (limits::PERP_MANIFEST_V1_PREV5_PLAIN_LEN, 14356),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let d = tmp.path();
            write_sealed_meta_aad(d, "s0_perp_manifest.sealed", len, MANIFEST_AAD);
            let r = assess_accounts_dir(d).unwrap();
            assert_eq!(
                r.perp_meta_findings[0].schema,
                MetaSchema::ManifestV1,
                "{len}"
            );
            assert_eq!(r.perp_meta_findings[0].payload_len, Some(want));
            assert!(meta_check(&r).ok, "{}", render(&r));
        }
    }

    #[test]
    fn a_manifest_of_another_length_stops() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_sealed_meta_aad(
            d,
            "s0_perp_manifest.sealed",
            limits::PERP_MANIFEST_V1_PLAIN_LEN + 56,
            MANIFEST_AAD,
        );
        let r = assess_accounts_dir(d).unwrap();
        assert_eq!(r.perp_meta_findings[0].schema, MetaSchema::Unknown);
        assert!(!meta_check(&r).ok, "an unknown manifest must STOP");
        assert!(!r.ok());
    }

    #[test]
    fn a_leftover_legacy_meta_beside_a_manifest_is_not_the_carrier() {
        // The enclave loads a manifest shard from the manifest only; a legacy meta its S8
        // cleanup has not yet removed is ignored there, so it is ignored here.
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_store_shard(d, 0, 2, 0, 20560);
        write_sealed_meta(d, "s0_perp_meta.sealed", 999);
        let r = assess_accounts_dir(d).unwrap();
        assert!(r.ok(), "{}", render(&r));
        assert_eq!(r.perp_meta_findings.len(), 1);
        assert_eq!(r.perp_meta_findings[0].schema, MetaSchema::ManifestV1);
    }

    #[test]
    fn store_slots_count_as_logical_files_not_physical() {
        // Production: 204 chunks. Every chunk in both slots is 408 slot files + 1 manifest =
        // 409 on disk, against a 216 cap. The migration carries 204 chunks + meta + log = 206.
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_file(d, "signer_list.sealed", 2256);
        write_store_shard(d, 0, 203, 203, 1000);
        let r = assess_accounts_dir(d).unwrap();
        assert_eq!(r.physical_files, 1 + 1 + 1 + 203 * 2);
        assert_eq!(r.perp_files_by_shard.get(&0), Some(&206));
        assert_eq!(r.total_files, 207);
        assert!(r.ok(), "{}", render(&r));
        let per_shard = r
            .checks
            .iter()
            .find(|c| c.axis.contains("per shard"))
            .unwrap();
        assert_eq!(per_shard.usage, 206);
        // and a real overflow of LOGICAL files still stops
        write_store_shard(d, 0, 215, 0, 1000);
        let r = assess_accounts_dir(d).unwrap();
        assert_eq!(r.perp_files_by_shard.get(&0), Some(&218));
        assert!(!r.ok());
    }

    #[test]
    fn the_payload_is_estimated_from_logical_sizes() {
        // 100 chunks of 100 000 B sealed, both slots: 20 MB on disk, ~10 MB carried.
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write_store_shard(d, 0, 100, 100, 100_000);
        let r = assess_accounts_dir(d).unwrap();
        let manifest = 560 + limits::PERP_MANIFEST_V1_PLAIN_LEN + MANIFEST_AAD;
        let carriers = 100 * 100_000 + 2000 + manifest;
        assert_eq!(
            r.est_payload_bytes,
            carriers - 102 * limits::SEAL_OVERHEAD_BYTES
        );
        assert!(r.total_sealed_bytes > limits::EXPORT_CIPHER_BUF_BYTES);
        assert!(r.ok(), "{}", render(&r));
    }
}
