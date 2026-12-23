//! Escrow posture driver.
//!
//! Every node periodically proves to its OWN enclave, from a quorum-signed XRPL ledger, how the
//! escrow account can be spent on-ledger: its AccountRoot (master key disabled? a regular key?) and
//! its SignerList (exactly the signer set the enclave sealed?). The enclave judges the proof and keeps
//! the verdict; it co-signs a withdrawal only while the last verdict is OK and recent. A NOT-OK verdict
//! is kept until the governance roles clear it (`sign-escrow-posture-clear-descriptor` per role, then
//! `escrow-posture-clear`), and signing then resumes only after the next OK proof.
//!
//! The host here is untrusted plumbing: it fetches one attested ledger and two state proofs and
//! forwards them. The enclave derives both ledger indexes itself and ignores ours, so a wrong or
//! malicious producer can only make the proof fail, never pass.

use std::time::Duration;

use anyhow::{Context, Result};
use sha2::{Digest, Sha256, Sha512};
use tracing::{debug, error, info, warn};

use crate::perp_client::PerpClient;
use crate::spv_proof::SpvFetchConfig;

/// Transport proof kinds the enclave accepts in a posture bundle (`xrpl_spv.h`).
pub const PROOF_KIND_ACCOUNTROOT: u8 = 0;
pub const PROOF_KIND_SIGNERLIST: u8 = 2;

/// The enclave's posture codes (`escrow_posture.h`). Mirrored for log text only: the enclave decides.
pub const ERR_STALE: i64 = -181;
pub const ERR_NONE: i64 = -182;
pub const ERR_EXPIRED: i64 = -183;
pub const ERR_BAD: i64 = -184;
pub const ERR_NO_CLOCK: i64 = -185;
pub const ERR_CLEAR: i64 = -186;

/// What a posture refusal code means, for logs and the operator.
pub fn posture_cause(rc: i64) -> Option<&'static str> {
    Some(match rc {
        ERR_STALE => {
            "the proof is older than the last proven posture or the sealed signer-list update"
        }
        ERR_NONE => "no escrow posture has been proven on this node yet",
        ERR_EXPIRED => "the last proven posture is too old against the attested clock",
        ERR_BAD => "the escrow posture is BAD and latched until a governance clear",
        ERR_NO_CLOCK => "the node has no attested clock yet",
        ERR_CLEAR => {
            "the governance clear was refused (not BAD, wrong epoch, or not enough role signatures)"
        }
        _ => return None,
    })
}

fn sha512half(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    let full = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&full[..32]);
    out
}

/// AccountRoot ledger index: SHA512Half(0x0061 || AccountID).
pub fn accountroot_keylet(account: &[u8; 20]) -> [u8; 32] {
    sha512half(&[&[0x00, 0x61], account])
}

/// SignerList ledger index: SHA512Half(0x0053 || AccountID || be32 SignerListID=0).
pub fn signerlist_keylet(account: &[u8; 20]) -> [u8; 32] {
    sha512half(&[&[0x00, 0x53], account, &[0, 0, 0, 0]])
}

/// The governance clear digest, byte for byte as the enclave derives it
/// (`escrow_posture_clear_digest`):
/// SHA-256("PERP_ESCROW_POSTURE_CLEAR_v1" || escrow[20] || le64 clear_epoch || le64 bad_ledger ||
///         le32 bad_reasons || governing_mrenclave[32] || membership_epoch_digest[32]).
pub fn clear_digest(
    escrow: &[u8; 20],
    clear_epoch: u64,
    bad_ledger: u64,
    bad_reasons: u32,
    gen: &crate::mrenclave_governance::GovContext,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"PERP_ESCROW_POSTURE_CLEAR_v1");
    h.update(escrow);
    h.update(clear_epoch.to_le_bytes());
    h.update(bad_ledger.to_le_bytes());
    h.update(bad_reasons.to_le_bytes());
    h.update(gen.governing_mrenclave);
    h.update(gen.membership_epoch_digest);
    h.finalize().into()
}

/// Driver configuration. On by default: with no proven posture the enclave co-signs no withdrawal,
/// so a node without the driver cannot take part in a withdrawal. `PERP_ESCROW_POSTURE=0` turns it off.
pub struct PostureDriverConfig {
    pub fetch: SpvFetchConfig,
    pub interval_secs: u64,
}

impl PostureDriverConfig {
    pub fn from_env(escrow: &str) -> Option<Self> {
        if std::env::var("PERP_ESCROW_POSTURE").ok().as_deref() == Some("0") {
            return None;
        }
        let http = crate::attested_clock::split_urls(
            "XRPL_RPC_URL",
            &["https://s.altnet.rippletest.net:51234"],
        );
        let ws = crate::attested_clock::split_urls(
            "XRPL_WS_URL",
            &["wss://s.altnet.rippletest.net:51233"],
        );
        // The patched proof node (one tiny path per entry) when the node has one; otherwise the
        // public node and a host-side rebuild from ledger_data. Same choice as the withdrawal sweep.
        let proof_url = std::env::var("PERP_ESCROW_POSTURE_PROOF_URL")
            .ok()
            .or_else(|| std::env::var("PERP_WITHDRAWAL_RECONCILE_PROOF_URL").ok());
        let prefer_getproofpath = proof_url.is_some();
        let http_url = proof_url.or_else(|| http.first().cloned())?;
        let env_u64 = |k: &str, d: u64| {
            std::env::var(k)
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(d)
        };
        Some(Self {
            fetch: SpvFetchConfig {
                http_url,
                ws_url: ws.first()?.clone(),
                escrow_account: escrow.to_string(),
                quorum: env_u64("PERP_ESCROW_POSTURE_QUORUM", 5) as usize,
                collect_secs: env_u64("PERP_ESCROW_POSTURE_COLLECT_SECS", 15),
                prefer_getproofpath,
            },
            // ~10 min against a freshness window of 2000 ledgers (~2 h): a few missed rounds
            // never stop withdrawals, a changed escrow is seen within minutes.
            interval_secs: env_u64("PERP_ESCROW_POSTURE_INTERVAL_SECS", 600).max(30),
        })
    }
}

/// One round: fetch an attested ledger with both proofs and hand it to the enclave.
/// Returns the enclave's answer (state name, ledger) or its refusal code.
async fn prove_once(
    cfg: &PostureDriverConfig,
    perp: &PerpClient,
    escrow_id: &[u8; 20],
) -> Result<Result<(String, u64, u64), i64>> {
    let targets = [
        (PROOF_KIND_ACCOUNTROOT, accountroot_keylet(escrow_id)),
        (PROOF_KIND_SIGNERLIST, signerlist_keylet(escrow_id)),
    ];
    let (seq, blob) = crate::spv_proof::fetch_state_proofs_bundle(&cfg.fetch, &targets)
        .await
        .context("posture proof fetch")?;
    match perp.escrow_posture_verify(&blob).await {
        Ok(v) => Ok(Ok((
            v["state"].as_str().unwrap_or("?").to_string(),
            v["ledger"].as_u64().unwrap_or(seq),
            v["reasons"].as_u64().unwrap_or(0),
        ))),
        Err(e) => {
            let msg = format!("{e:#}");
            match crate::perp_client::rc_from_error(&msg) {
                Some(rc) => Ok(Err(rc)),
                None => Err(e),
            }
        }
    }
}

/// The loop. Never exits.
/// The enclave's `ESCROW_POSTURE_MAX_AGE_LEDGERS`: a GOOD verdict older than this, against the
/// attested clock, gates withdrawals with `ERR_EXPIRED`.
pub const MAX_AGE_LEDGERS: u64 = 2000;

/// Raise the near-expiry alarm once no OK proof has been accepted for this long. At a fast 3 s per
/// ledger the posture expires after 2000 × 3 s = 100 min; alarming at half of that leaves an operator
/// time to act before withdrawals start refusing. Wall-clock on purpose: it must fire precisely when
/// the proof path itself is what stalled.
pub const NEAR_EXPIRY_AFTER: Duration = Duration::from_secs(MAX_AGE_LEDGERS * 3 / 2);

/// Whether the near-expiry alarm is due, `since_ok` after the last accepted OK proof (or the start).
pub fn near_expiry(since_ok: Duration) -> bool {
    since_ok >= NEAR_EXPIRY_AFTER
}

/// The liveness alarm: GOOD expires silently into refused withdrawals, so say it before it does —
/// and, once the gate already refuses with ERR_EXPIRED, say that.
async fn liveness_check(perp: &PerpClient, since_ok: Duration) {
    if !near_expiry(since_ok) {
        return;
    }
    let gate = perp
        .escrow_posture_status()
        .await
        .ok()
        .and_then(|v| v["gate_rc"].as_i64());
    if gate == Some(ERR_EXPIRED) {
        error!(
            metric = "escrow_posture_expired",
            minutes_since_ok = since_ok.as_secs() / 60,
            "ESCROW POSTURE EXPIRED: no fresh OK proof, so this node co-signs no withdrawal (-183) \
             until the posture driver proves the escrow again"
        );
    } else {
        error!(
            metric = "escrow_posture_near_expiry",
            minutes_since_ok = since_ok.as_secs() / 60,
            gate = ?gate,
            "escrow posture: no OK proof accepted for {} min; withdrawals start refusing (-183) when \
             the last one is {MAX_AGE_LEDGERS} ledgers old — check the posture driver and its proof node",
            since_ok.as_secs() / 60
        );
    }
}

pub async fn run_escrow_posture(cfg: PostureDriverConfig, perp: PerpClient) {
    let escrow_id = match crate::xrpl_signer::decode_xrpl_address(&cfg.fetch.escrow_account) {
        Ok(a) => a,
        Err(e) => {
            error!(err = %format!("{e:#}"), "escrow posture driver NOT started: escrow address does not decode");
            return;
        }
    };
    info!(
        interval_secs = cfg.interval_secs,
        getproofpath = cfg.fetch.prefer_getproofpath,
        "escrow posture driver started (every node proves to its own enclave)"
    );
    // A short first delay so the attested clock has a ledger before the first proof is judged.
    let mut wait = Duration::from_secs(20);
    let mut last_ok = std::time::Instant::now();
    loop {
        tokio::time::sleep(wait).await;
        wait = Duration::from_secs(cfg.interval_secs);
        match prove_once(&cfg, &perp, &escrow_id).await {
            Ok(Ok((state, ledger, _))) if state == "ok" => {
                last_ok = std::time::Instant::now();
                info!(
                    metric = "escrow_posture_ok_total",
                    ledger, "escrow posture proven OK"
                );
            }
            Ok(Ok((state, ledger, reasons))) => {
                error!(
                    metric = "escrow_posture_bad",
                    state = %state,
                    ledger,
                    reasons,
                    "ESCROW POSTURE IS NOT OK: this node co-signs no withdrawal until the governance \
                     roles clear it and a fresh OK proof follows. reasons: 1 = master key enabled, \
                     2 = regular key set, 4 = signer list differs from the sealed set"
                );
            }
            Ok(Err(rc)) if rc == ERR_STALE => {
                debug!(rc, "escrow posture: proof not newer than the last one (normal when ledgers are slow)");
                wait = Duration::from_secs(60);
            }
            Ok(Err(rc)) => {
                let cause = posture_cause(rc)
                    .or_else(|| crate::attested_clock::spv_cause(rc))
                    .unwrap_or("(no cause name for this code)");
                warn!(
                    metric = "escrow_posture_refused_total",
                    rc, cause, "escrow posture proof refused"
                );
                wait = Duration::from_secs(cfg.interval_secs.min(120));
            }
            Err(e) => {
                warn!(err = %format!("{e:#}"), "escrow posture round failed before the enclave (retrying)");
                wait = Duration::from_secs(cfg.interval_secs.min(120));
            }
        }
        liveness_check(&perp, last_ok.elapsed()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_near_expiry_alarm_fires_well_before_a_fast_ledger_expiry() {
        assert!(!near_expiry(Duration::from_secs(0)));
        assert!(!near_expiry(NEAR_EXPIRY_AFTER - Duration::from_secs(1)));
        assert!(near_expiry(NEAR_EXPIRY_AFTER));
        // at 3 s ledgers the posture lasts MAX_AGE_LEDGERS * 3 s; the alarm is at half of it
        assert_eq!(NEAR_EXPIRY_AFTER.as_secs() * 2, MAX_AGE_LEDGERS * 3);
        // and it never waits less than several driver rounds (default interval 600 s)
        assert!(NEAR_EXPIRY_AFTER.as_secs() >= 4 * 600);
    }

    fn unhex<const N: usize>(h: &str) -> [u8; N] {
        let v = hex::decode(h).unwrap();
        let mut a = [0u8; N];
        a.copy_from_slice(&v);
        a
    }

    /// The live testnet escrow's indexes, as the ledger itself reports them.
    #[test]
    fn keylets_match_the_ledger() {
        let esc =
            crate::xrpl_signer::decode_xrpl_address("rpKBUWCTejLt9HvfvosTqPpFx1cptvwXzx").unwrap();
        assert_eq!(esc, unhex::<20>("0E682058A333F23A27C9DA0EBF8977C90AB705AB"));
        assert_eq!(
            hex::encode_upper(accountroot_keylet(&esc)),
            "92ADF1252D37A07BFC5B3C9ABF937A88EF08387EE9865EFBB85B28697A73DFA6"
        );
        assert_eq!(
            hex::encode_upper(signerlist_keylet(&esc)),
            "E0EEB290419E0B634699EB0012CFDD93F38956E4B1B36B2AFE22C42E2DD7EEEC"
        );
    }

    /// Pinned to the vector the enclave's own test pins (an independent hashlib computation),
    /// so the operator tool and the enclave cannot drift apart.
    #[test]
    fn clear_digest_matches_the_enclave_vector() {
        let esc = unhex::<20>("0E682058A333F23A27C9DA0EBF8977C90AB705AB");
        let gen = crate::mrenclave_governance::GovContext {
            governing_mrenclave: [0xAA; 32],
            membership_epoch_digest: [0xBB; 32],
        };
        assert_eq!(
            hex::encode_upper(clear_digest(&esc, 1, 734448, 0x4, &gen)),
            "E54EC47D0C0629CB1CB960AC0D8C47FC2B1222C05D258CCD3281A33A76B8E30C"
        );
        assert_ne!(
            clear_digest(&esc, 2, 734448, 0x4, &gen),
            clear_digest(&esc, 1, 734448, 0x4, &gen)
        );
    }

    #[test]
    fn posture_codes_have_distinct_causes() {
        let codes = [
            ERR_STALE,
            ERR_NONE,
            ERR_EXPIRED,
            ERR_BAD,
            ERR_NO_CLOCK,
            ERR_CLEAR,
        ];
        let mut seen = std::collections::HashSet::new();
        for c in codes {
            assert!(seen.insert(posture_cause(c).unwrap()));
        }
        assert_eq!(posture_cause(-180), None);
        assert_eq!(posture_cause(-187), None);
    }
}
