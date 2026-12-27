//! Phase 2.1c-E — `node-deploy` subcommand. Runs locally on a single
//! node by its operator. Stops local services, backs up the previous
//! binaries with a timestamp suffix, installs the new orchestrator +
//! enclave artefacts, restarts the enclave service.
//!
//! Each operator deploys their own node from their own machine — no
//! cross-operator SSH, no central coordinator host. Per
//! `docs/multi-operator-architecture.md` §7.2: "each operator
//! independently deploys" — this subcommand is the codification of
//! that step.
//!
//! Single-mode: orchestrator stays DOWN after `node-deploy` regardless
//! of network. Operators run `node-config-apply` afterwards (which
//! restarts the orchestrator with the discovered roster). On a fresh
//! MRENCLAVE the chain is `node-deploy` → `node-bootstrap` →
//! `node-config-apply`; on an MRENCLAVE-preserved orchestrator-only
//! update it's `node-deploy` → `node-config-apply` (no re-bootstrap
//! needed since the local enclave's keypair survives).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use tokio::process::Command;
use tracing::info;

/// Artefact set the operator points at. Consumed directly on the
/// local node — no scp, no remote staging.
#[derive(Debug)]
pub struct LocalArtefactSet {
    pub orchestrator: PathBuf,
    pub enclave_signed_so: PathBuf,
    pub perp_dex_server: PathBuf,
    /// Optional `build-manifest.txt` (typically alongside the enclave
    /// dist dir). When present, SHAs are cross-checked + expected
    /// MRENCLAVE is logged for operator confirmation.
    pub build_manifest: Option<PathBuf>,
}

#[derive(Debug, Default)]
pub struct BuildManifest {
    pub git_sha: Option<String>,
    pub enclave_sha256: Option<String>,
    pub server_sha256: Option<String>,
    pub mrenclave: Option<String>,
}

#[derive(Debug)]
pub struct NodeDeployResult {
    pub mrenclave: String,
    pub backup_suffix: String,
}

/// Where the deployed binaries live on a typical operator VM. Hard-
/// coded to match the existing testnet topology; future versions may
/// take this as a flag if mainnet operators put things elsewhere.
const DEPLOY_DIR: &str = "/home/azureuser/perp";

/// Per-node orchestrator service unit. The systemd unit shipped in
/// `EthSignerEnclave/scripts/systemd/perp-dex-orchestrator.service`.
const ORCHESTRATOR_UNIT: &str = "perp-dex-orchestrator";

/// Per-node enclave service unit.
const ENCLAVE_UNIT: &str = "perp-dex-enclave";

/// REQ-8 Path A side-by-side deploy: where the NEW enclave lives,
/// alongside the still-running OLD on port 9088 + DEPLOY_DIR.
const DEPLOY_DIR_NEW: &str = "/home/azureuser/perp-next";

/// systemd unit for the NEW enclave during a side-by-side migration.
/// Operator pre-stages /etc/systemd/system/perp-dex-enclave-next.service
/// before invoking `node-deploy --side-by-side` (sample in
/// docs/path-a-runbook ships with commit 11).
const ENCLAVE_UNIT_NEW: &str = "perp-dex-enclave-next";

/// Port the NEW enclave listens on for the duration of the migration.
/// Per REQ-7 §3.3 step 2: "old enclave on port 9088 [...] new enclave
/// on port 9089". After ceremony completion the operator's promotion
/// step (commit 11) stops the OLD service and reroutes external
/// traffic; the NEW enclave can either keep 9089 or rebind to 9088
/// depending on the operator's TLS-cert + reverse-proxy topology.
const ENCLAVE_PORT_NEW: u16 = 9089;

/// One enclave slot on a node: its systemd unit and the directory it runs from. The slot's
/// `config.json` names the port it listens on and its accounts dir.
///
/// The dry run's boot check and its cleanup act on whichever slot is NEW for THIS ceremony,
/// and which slot that is depends on the cluster's layout, not on the slot's name: after a
/// re-genesis the live cluster can sit in `perp-next/` on 9089 with the free slot in `perp/`
/// on 9088. So the slot is resolved from the port the request names, never assumed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnclaveSlot {
    pub unit: &'static str,
    pub deploy_dir: &'static str,
}

const SLOTS: [EnclaveSlot; 2] = [
    EnclaveSlot {
        unit: ENCLAVE_UNIT,
        deploy_dir: DEPLOY_DIR,
    },
    EnclaveSlot {
        unit: ENCLAVE_UNIT_NEW,
        deploy_dir: DEPLOY_DIR_NEW,
    },
];

/// The port of an enclave API base such as `https://localhost:9088` (a trailing `/v1` or other
/// path is ignored). An explicit port is required: guessing 443 for an enclave base would
/// resolve to no slot at best.
pub fn port_of_base(base: &str) -> Result<u16> {
    let url = reqwest::Url::parse(base).with_context(|| format!("parse enclave base {base:?}"))?;
    url.port()
        .ok_or_else(|| anyhow::anyhow!("enclave base {base:?} names no explicit port"))
}

fn port_from_config_json(json: &str) -> Option<u16> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    u16::try_from(v.get("port")?.as_u64()?).ok()
}

/// Which slot listens on `port`, judged from each slot's own `config.json`. Exactly one must
/// match. Pure over `read_config` so every branch can be tested without a node.
fn resolve_slot_with(
    port: u16,
    read_config: impl Fn(&str) -> Option<String>,
) -> Result<EnclaveSlot> {
    let matches: Vec<EnclaveSlot> = SLOTS
        .iter()
        .copied()
        .filter(|slot| {
            read_config(&format!("{}/config.json", slot.deploy_dir))
                .and_then(|j| port_from_config_json(&j))
                == Some(port)
        })
        .collect();
    match matches.as_slice() {
        [one] => Ok(*one),
        [] => bail!("no enclave slot on this node is configured for port {port}"),
        _ => bail!("more than one enclave slot on this node is configured for port {port}"),
    }
}

pub fn resolve_slot(port: u16) -> Result<EnclaveSlot> {
    resolve_slot_with(port, |path| std::fs::read_to_string(path).ok())
}

/// The ports a migrate-state request may use. NEW must be neither OLD nor the enclave this
/// orchestrator serves: a dry run stops NEW and DELETES its sealed files, so pointing NEW at a
/// live enclave would erase live state. Checked before the ceremony starts, for real runs too —
/// migrating into the enclave you are exporting from, or into the one you serve, is never
/// meant.
pub fn check_migration_ports(old_port: u16, new_port: u16, own_port: u16) -> Result<()> {
    if new_port == old_port {
        bail!("NEW and OLD are the same enclave (port {new_port}); refusing");
    }
    if new_port == own_port {
        bail!(
            "NEW (port {new_port}) is the enclave this orchestrator serves; a dry run would stop \
             it and delete its sealed state. Refusing"
        );
    }
    Ok(())
}

pub async fn deploy_local(artefacts: &LocalArtefactSet) -> Result<NodeDeployResult> {
    info!("node-deploy starting (local node only)");

    // 1. Pre-flight: artefact files exist and (optionally) SHAs match
    //    the manifest. Bails before touching services on mismatch.
    let local_shas = compute_local_shas(artefacts)?;
    let mut expected_mrenclave: Option<String> = None;
    if let Some(path) = artefacts.build_manifest.as_ref() {
        let manifest =
            parse_build_manifest(path).with_context(|| format!("read build manifest {path:?}"))?;
        verify_shas_against_manifest(&local_shas, &manifest)?;
        if let Some(git) = &manifest.git_sha {
            info!(manifest_git_sha = %git, "build manifest");
        }
        if let Some(mre) = &manifest.mrenclave {
            info!(expected_mrenclave = %mre, "manifest pins MRENCLAVE");
            expected_mrenclave = Some(mre.clone());
        }
    }
    for (label, sha) in &local_shas {
        info!(artefact = %label, sha_short = &sha[..16], "local artefact ready");
    }

    let ts = format_timestamp();

    // 2. Stop both services. Downtime window starts here.
    info!("[1/5] systemctl stop both services");
    sudo_systemctl(&["stop", ORCHESTRATOR_UNIT, ENCLAVE_UNIT]).await?;

    // 3. Backup existing binaries + accounts/ + signers_config.json
    //    with a timestamp suffix. accounts/ is preserved as a forensic
    //    backup; the new MRENCLAVE (if it changed) cannot decrypt it,
    //    but we never delete sealed state blind.
    info!(ts = %ts, "[2/5] backing up prior artefacts");
    backup_existing(&ts)?;

    // 4. Install new binaries. `install -m` sets perms; mv-then-rename
    //    is atomic at the filesystem level.
    info!("[3/5] installing new artefacts");
    install_artefact(
        &artefacts.orchestrator,
        &format!("{DEPLOY_DIR}/perp-dex-orchestrator"),
        0o755,
    )?;
    install_artefact(
        &artefacts.perp_dex_server,
        &format!("{DEPLOY_DIR}/perp-dex-server"),
        0o755,
    )?;
    install_artefact(
        &artefacts.enclave_signed_so,
        &format!("{DEPLOY_DIR}/enclave.signed.so"),
        0o644,
    )?;

    // 5. Start enclave only. Orchestrator stays DOWN — operator runs
    //    node-config-apply (Phase 2.1c-C) next, which will restart the
    //    orchestrator with the discovered roster.
    info!("[4/5] systemctl start perp-dex-enclave");
    sudo_systemctl(&["start", ENCLAVE_UNIT]).await?;

    // 6. Verify enclave health + capture new MRENCLAVE.
    tokio::time::sleep(Duration::from_secs(5)).await;
    info!("[5/5] verifying enclave /version");
    let out = Command::new("curl")
        .args([
            "-k",
            "-s",
            "--max-time",
            "5",
            "https://localhost:9088/version",
        ])
        .output()
        .await
        .context("curl /version failed")?;
    if !out.status.success() {
        bail!(
            "curl /version exited {:?}: stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let v: serde_json::Value =
        serde_json::from_slice(&out.stdout).context("parse /version JSON")?;
    let mrenclave = v["mrenclave"]
        .as_str()
        .context("missing mrenclave field on /version")?
        .to_string();

    if let Some(expected) = expected_mrenclave {
        if mrenclave != expected {
            bail!(
                "MRENCLAVE mismatch: enclave reports {mrenclave}, manifest expected {expected}. \
                 The enclave running is NOT the one we deployed. Investigate before proceeding."
            );
        }
        info!("MRENCLAVE matches manifest");
    }

    info!(mrenclave_short = &mrenclave[..24], "node-deploy complete");
    info!("Orchestrator is STOPPED. Run `node-config-apply` next to restart it with discovered roster.");

    Ok(NodeDeployResult {
        mrenclave,
        backup_suffix: ts,
    })
}

// ── Backup + install ─────────────────────────────────────────────

fn backup_existing(ts: &str) -> Result<()> {
    let candidates = [
        ("enclave.signed.so", false),
        ("perp-dex-server", false),
        ("perp-dex-orchestrator", false),
        ("signers_config.json", true), // copy, don't move
    ];
    for (name, copy_only) in candidates {
        let src = PathBuf::from(format!("{DEPLOY_DIR}/{name}"));
        if !src.exists() {
            continue;
        }
        let dst = PathBuf::from(format!("{DEPLOY_DIR}/{name}.prev-{ts}"));
        if copy_only {
            std::fs::copy(&src, &dst).with_context(|| format!("copy {src:?} → {dst:?}"))?;
        } else {
            std::fs::rename(&src, &dst).with_context(|| format!("rename {src:?} → {dst:?}"))?;
        }
    }
    let accounts = PathBuf::from(format!("{DEPLOY_DIR}/accounts"));
    if accounts.exists() {
        let backup = PathBuf::from(format!("{DEPLOY_DIR}/accounts.prev-{ts}"));
        std::fs::rename(&accounts, &backup)
            .with_context(|| format!("rename accounts → {backup:?}"))?;
    }
    std::fs::create_dir_all(format!("{DEPLOY_DIR}/accounts"))
        .context("recreate empty accounts/")?;

    // Ownership invariant: `accounts/` must match the parent
    // (DEPLOY_DIR) so the unprivileged daemon-running user can write
    // sealed account files to it. If the operator (or their AI
    // assistant) accidentally invoked `node-deploy` via outer sudo, the
    // freshly-created dir would be `root:root` and the enclave would
    // fail `/pool/generate` with "Failed to generate account". Match
    // ownership to the parent dir's, which is the deploy account.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let parent_meta =
            std::fs::metadata(DEPLOY_DIR).with_context(|| format!("stat {DEPLOY_DIR}"))?;
        let target = format!("{DEPLOY_DIR}/accounts");
        // Only attempt chown if we'd actually change ownership; chown
        // requires CAP_CHOWN if mismatched, which we'll have if running
        // via outer sudo and skip silently if not.
        let curr_meta = std::fs::metadata(&target)?;
        if curr_meta.uid() != parent_meta.uid() || curr_meta.gid() != parent_meta.gid() {
            // Best effort — `chown` shells out so we don't pull in
            // libc bindings just for this. Failure is logged but not
            // fatal; the operator will see /pool/generate 500 and can
            // chown manually.
            let status = std::process::Command::new("chown")
                .arg(format!("{}:{}", parent_meta.uid(), parent_meta.gid()))
                .arg(&target)
                .status();
            match status {
                Ok(s) if s.success() => {
                    info!(target = %target, uid = parent_meta.uid(), "chown'd accounts/ to deploy-dir owner");
                }
                Ok(s) => {
                    tracing::warn!(target = %target, status = ?s.code(), "chown accounts/ failed; daemon may not be able to write to it");
                }
                Err(e) => {
                    tracing::warn!(target = %target, "chown accounts/ failed: {e}");
                }
            }
        }
    }

    Ok(())
}

fn install_artefact(src: &Path, dst: &str, mode: u32) -> Result<()> {
    let dst_path = PathBuf::from(dst);
    std::fs::copy(src, &dst_path).with_context(|| format!("copy {src:?} → {dst_path:?}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dst_path, std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("chmod {mode:o} {dst_path:?}"))?;
    }
    let _ = mode; // silences unused warning on non-unix
    Ok(())
}

async fn sudo_systemctl(args: &[&str]) -> Result<()> {
    let out = Command::new("sudo")
        .arg("systemctl")
        .args(args)
        .output()
        .await
        .context("spawn sudo systemctl")?;
    if !out.status.success() {
        bail!(
            "sudo systemctl {} failed (status {:?}): stderr={}",
            args.join(" "),
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

// ── SHA + manifest helpers ────────────────────────────────────────

fn compute_sha256(path: &Path) -> Result<String> {
    let bytes = std::fs::read(path).with_context(|| format!("read {path:?}"))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(hex::encode(hasher.finalize()))
}

fn compute_local_shas(artefacts: &LocalArtefactSet) -> Result<HashMap<&'static str, String>> {
    let mut out = HashMap::new();
    out.insert("orchestrator", compute_sha256(&artefacts.orchestrator)?);
    out.insert(
        "enclave_signed_so",
        compute_sha256(&artefacts.enclave_signed_so)?,
    );
    out.insert(
        "perp_dex_server",
        compute_sha256(&artefacts.perp_dex_server)?,
    );
    Ok(out)
}

pub fn parse_build_manifest(path: &Path) -> Result<BuildManifest> {
    let text = std::fs::read_to_string(path).with_context(|| format!("read {path:?}"))?;
    let mut m = BuildManifest::default();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = match line.split_once('=') {
            Some(kv) => kv,
            None => continue,
        };
        match k.trim() {
            "git_sha" => m.git_sha = Some(v.trim().to_string()),
            "enclave_sha256" => m.enclave_sha256 = Some(v.trim().to_string()),
            "server_sha256" => m.server_sha256 = Some(v.trim().to_string()),
            "mrenclave" => m.mrenclave = Some(v.trim().to_string()),
            _ => {}
        }
    }
    Ok(m)
}

fn verify_shas_against_manifest(
    local: &HashMap<&'static str, String>,
    manifest: &BuildManifest,
) -> Result<()> {
    if let Some(expected) = &manifest.enclave_sha256 {
        let got = local
            .get("enclave_signed_so")
            .context("local enclave sha missing")?;
        if got != expected {
            bail!("enclave_signed_so SHA mismatch: local {got}, manifest {expected}");
        }
    }
    if let Some(expected) = &manifest.server_sha256 {
        let got = local
            .get("perp_dex_server")
            .context("local server sha missing")?;
        if got != expected {
            bail!("perp_dex_server SHA mismatch: local {got}, manifest {expected}");
        }
    }
    Ok(())
}

fn format_timestamp() -> String {
    let output = std::process::Command::new("date")
        .args(["-u", "+%Y%m%d-%H%M%S"])
        .output();
    match output {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        _ => SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs().to_string())
            .unwrap_or_else(|_| "0".to_string()),
    }
}

// ── REQ-8 Path A: side-by-side deploy ────────────────────────────

#[derive(Debug)]
pub struct SideBySideDeployResult {
    pub mrenclave_new: String,
    pub deploy_dir: PathBuf,
    pub unit: String,
    pub port: u16,
}

/// Phase REQ-8 commit 10: install + start the NEW enclave alongside
/// the still-running OLD without touching OLD. Refuses to proceed if
/// the OLD service is not active (no state to migrate from), if the
/// NEW systemd unit is missing (operator pre-stages it), if the NEW
/// deploy dir is occupied (half-completed prior attempt), or if the
/// NEW port is already listening.
///
/// On success: NEW enclave is alive on port 9089 with a fresh
/// MRENCLAVE; OLD enclave continues serving traffic on 9088
/// untouched. Operator next invokes the ceremony driver
/// (commit 11: POST /admin/migrate-state on OLD's orchestrator).
pub async fn deploy_local_side_by_side(
    artefacts: &LocalArtefactSet,
) -> Result<SideBySideDeployResult> {
    info!("node-deploy --side-by-side starting (NEW enclave alongside OLD)");

    // 1. Pre-flight checks specific to side-by-side deploy. None of
    //    these mutate filesystem or services — fail fast before any
    //    side effect.
    preflight_old_running().await?;
    preflight_new_unit_exists()?;
    preflight_new_dir_clean()?;
    preflight_new_port_free().await?;

    // 2. SHA + manifest cross-check (same logic as deploy_local).
    let local_shas = compute_local_shas(artefacts)?;
    let mut expected_mrenclave: Option<String> = None;
    if let Some(path) = artefacts.build_manifest.as_ref() {
        let manifest =
            parse_build_manifest(path).with_context(|| format!("read build manifest {path:?}"))?;
        verify_shas_against_manifest(&local_shas, &manifest)?;
        if let Some(git) = &manifest.git_sha {
            info!(manifest_git_sha = %git, "build manifest");
        }
        if let Some(mre) = &manifest.mrenclave {
            info!(expected_mrenclave_new = %mre, "manifest pins MRENCLAVE_new");
            expected_mrenclave = Some(mre.clone());
        }
    }

    // 3. Prepare NEW deploy dir + accounts/ subdir with parent-
    //    matching ownership. Mirrors the OLD-side discipline from
    //    backup_existing (post-mortem fix where root-owned accounts/
    //    blocked the daemon-running user from writing sealed files).
    info!("[1/4] preparing NEW deploy dir {}", DEPLOY_DIR_NEW);
    std::fs::create_dir_all(DEPLOY_DIR_NEW).with_context(|| format!("mkdir {DEPLOY_DIR_NEW}"))?;
    let accounts_dir = format!("{DEPLOY_DIR_NEW}/accounts");
    std::fs::create_dir_all(&accounts_dir).with_context(|| format!("mkdir {accounts_dir}"))?;
    chown_to_parent(&accounts_dir);

    // 4. Install artefacts.
    info!("[2/4] installing NEW artefacts to {}", DEPLOY_DIR_NEW);
    install_artefact(
        &artefacts.orchestrator,
        &format!("{DEPLOY_DIR_NEW}/perp-dex-orchestrator"),
        0o755,
    )?;
    install_artefact(
        &artefacts.perp_dex_server,
        &format!("{DEPLOY_DIR_NEW}/perp-dex-server"),
        0o755,
    )?;
    install_artefact(
        &artefacts.enclave_signed_so,
        &format!("{DEPLOY_DIR_NEW}/enclave.signed.so"),
        0o644,
    )?;

    // 5. Start NEW enclave service. OLD is NOT touched.
    info!("[3/4] systemctl start {ENCLAVE_UNIT_NEW}");
    sudo_systemctl(&["start", ENCLAVE_UNIT_NEW]).await?;

    // 6. Verify NEW health on port 9089. Loop briefly because enclave
    //    init takes a moment; budget = 30 s total.
    info!(
        "[4/4] verifying NEW enclave /version on port {}",
        ENCLAVE_PORT_NEW
    );
    let mrenclave_new = curl_version_with_retry(ENCLAVE_PORT_NEW, Duration::from_secs(30)).await?;

    if let Some(expected) = expected_mrenclave {
        if mrenclave_new != expected {
            bail!(
                "MRENCLAVE mismatch on NEW enclave: reports {mrenclave_new}, manifest expected {expected}. \
                 Stop {ENCLAVE_UNIT_NEW}, investigate which enclave is actually running, before proceeding to ceremony."
            );
        }
        info!("MRENCLAVE_new matches manifest");
    }

    info!(
        mrenclave_new_short = &mrenclave_new[..24],
        "NEW enclave alive alongside OLD; ready for migration ceremony driver"
    );
    info!(
        "OLD enclave (port 9088) UNTOUCHED. Run `POST /admin/migrate-state` on OLD's orchestrator next \
         (commit 11) to drive the ceremony."
    );

    Ok(SideBySideDeployResult {
        mrenclave_new,
        deploy_dir: PathBuf::from(DEPLOY_DIR_NEW),
        unit: ENCLAVE_UNIT_NEW.to_string(),
        port: ENCLAVE_PORT_NEW,
    })
}

/// What a step-5a boot actually proved. Returned and surfaced in the admin response so an
/// operator cannot mistake a boot that was SKIPPED for one that PASSED — the distinction that
/// cost a bump once already.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct BootProof {
    /// LOGICAL sealed files (`logical_file_names`) in NEW's accounts dir before the restart.
    /// A migrated set is ~180 files; a
    /// count of 0 or 1 means there is nothing to boot ON, and booting anyway proves nothing.
    pub sealed_files_before: usize,
    /// After, counted the same way. A boot must READ the set, never consume or rewrite it. An
    /// incremental-store enclave's first save after the import replaces the imported legacy
    /// names with slots and a manifest; that moves no logical file, so it is not a change here.
    pub sealed_files_after: usize,
    /// Did NEW answer /version again within the budget.
    pub came_back: bool,
    pub mrenclave_after: Option<String>,
    /// Did the enclave PRINT, on this boot, that it verified the migration manifest. Reported, not
    /// judged: the line is an INFO line, and a production enclave (SGX_DEBUG=0) compiles every
    /// INFO line out, so it is false on every production boot whatever happened. The verdict
    /// reads `manifest_rewritten_on_boot` and `log_carry` instead, which a production enclave
    /// does produce.
    pub post_migration_marker: bool,
    /// Was `migration_manifest.sealed` written AFTER NEW was stopped for this boot. The enclave
    /// writes that file in exactly two places: the import (which finished before the stop), and
    /// the startup load, which rewrites it consumed (file_count = 0) only after it unsealed it,
    /// checked its schema, integrity hash and target MRENCLAVE, and verified the size and
    /// SHA-256 of every file it lists. A manifest the startup load did not find is not written,
    /// and a bad one refuses the boot. So a write after the restart is the startup load's own
    /// proof that it verified the migration, on any build. This is what separates "it booted"
    /// from "it booted ON THE MIGRATED STATE".
    pub manifest_rewritten_on_boot: bool,
    /// Log mode only (the dry run carried a cut): the replicated-log state NEW serves after the
    /// boot, next to OLD's and the cut's. `None` in legacy mode.
    pub log_carry: Option<LogCarry>,
    /// The enclave's own refusal sentence, if it printed one on this boot.
    pub load_refusal: Option<String>,
    /// LOGICAL sealed file names (store slots and the store manifest mapped to the names the
    /// migration carries) present in OLD's accounts dir but absent from NEW's, i.e. what the
    /// migration did not carry. The count alone cannot answer this: OLD holds 183 files and the
    /// rehearsal wrote 182, and "182" says nothing about WHICH one is missing. If it is a
    /// node's own `.account` file, the ceremony would be losing the operator's pool material —
    /// and that question must be answered BEFORE the irreversible step, not by §4 afterwards.
    pub missing_from_new: Vec<String>,
    /// And the reverse: names NEW has that OLD does not. Expected to contain the fresh
    /// migration manifest; anything else is worth a look.
    pub extra_in_new: Vec<String>,
}

/// One enclave's replicated-log state as its public routes serve it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct LogSnapshot {
    pub seq: u64,
    pub chain_hash: String,
    pub view_digest: String,
    pub allowlist_epoch: u64,
    pub allowlist_digest: String,
}

/// What step 5a read in log mode: the cut the export was bound to, OLD (quiesced, still at the
/// cut) and NEW booted on the migrated set. `None` for a side that could not be read.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct LogCarry {
    pub cut_seq: u64,
    pub cut_chain_hash: String,
    pub old: Option<LogSnapshot>,
    pub new: Option<LogSnapshot>,
}

/// Log mode: NEW must serve exactly the cut (head seq + chain hash), and the same view digest
/// and allowlist head as OLD. A NEW that did not adopt the migrated state has no log at all, so
/// this cannot pass for one. Fail-closed: a side that cannot be read fails.
fn judge_log_carry(c: &LogCarry, view_format_change: bool) -> Result<(), String> {
    let Some(new) = &c.new else {
        return Err(
            "NEW serves no replicated-log state after booting on the migrated set \
                    (log head off or unreadable). A NEW that adopted the migrated state serves \
                    the cut's head; one that did not has no log."
                .to_string(),
        );
    };
    let Some(old) = &c.old else {
        return Err(
            "OLD's replicated-log state could not be read, so NEW cannot be compared to it."
                .to_string(),
        );
    };
    if new.seq != c.cut_seq || new.chain_hash != c.cut_chain_hash {
        return Err(format!(
            "NEW's log head after the boot is seq {} chain {}, the cut is seq {} chain {}: NEW \
             is not on the migrated state.",
            new.seq, new.chain_hash, c.cut_seq, c.cut_chain_hash
        ));
    }
    if new.seq != old.seq
        || new.chain_hash != old.chain_hash
        || new.allowlist_epoch != old.allowlist_epoch
        || new.allowlist_digest != old.allowlist_digest
    {
        return Err(format!(
            "NEW's log state after the boot differs from OLD's at the cut: NEW {new:?}, OLD \
             {old:?}. The log head and the allowlist head must be carried unchanged."
        ));
    }
    // The view digest. Without the flag: byte-equal to OLD's, as served by /v1/perp/log/view.
    // With view_format_change the content match is proven by the enclave, not by this echo:
    // NEW's startup load recomputes the view over the restored state in the format the section
    // was sealed in and refuses the boot (-139) unless it equals the digest sealed in OLD's
    // authenticated export. judge_boot_proof has already REQUIRED that proof (NEW came back,
    // printed no load refusal, consumed the manifest) before it gets here; what NEW serves
    // afterwards is the same content in the new format. The flag is per request, for one bump
    // that changes the view format; the ceremony also requires the NEW digests of all members
    // to be equal.
    if new.view_digest != old.view_digest && !view_format_change {
        return Err(format!(
            "NEW's log state after the boot differs from OLD's at the cut: NEW {new:?}, OLD \
             {old:?}. The view digest and the allowlist head must be carried unchanged. If this \
             bump changes the view format, request it with view_digest_format_change."
        ));
    }
    Ok(())
}

/// Names that may legitimately be absent from NEW, with the reason each one is here.
///
/// Deliberately tiny and explicit. The catastrophic direction for a fail-closed check is the
/// FALSE REJECT — refusing a sound migration teaches an operator to bypass the check — so the
/// exemptions are named rather than pattern-matched, and anything NOT on this list that goes
/// missing fails the boot.
const MAY_BE_ABSENT_FROM_NEW: &[&str] = &[
    // NEW maintains its OWN replay-protection set; it consumed this ceremony's nonce itself.
    "recent_nonces.sealed",
    // OLD's retired-marker, which only exists after OLD retires — never carried forward.
    "path_a_retired.sealed",
];

/// `s<shard>_perp_baseline.sealed`: a WRITE-ONLY audit marker. The enclave never reads it
/// (Enclave.cpp, "The former load_perp_baseline_marker reader was removed with AC-BASE-3″"),
/// and it is not a Path-A section by design. The one-shot it records travels in the migrated
/// `perp_meta`; after a migration a second SPV arm on NEW returns -62. Matched exactly, digits
/// only, so no other name slips through.
fn is_write_only_baseline_marker(name: &str) -> bool {
    name.strip_prefix('s')
        .and_then(|rest| rest.strip_suffix("_perp_baseline.sealed"))
        .is_some_and(|shard| !shard.is_empty() && shard.bytes().all(|b| b.is_ascii_digit()))
}

/// Absences that do NOT fail the boot but leave a REQUIRED follow-up, each with what is lost.
///
/// A second list rather than more entries in the first one, because these are not the same kind
/// of thing. The names above are absent for a reason that needs no action. These are absent
/// because the migration does not carry them, which means something has to be re-established
/// afterwards — and an exemption that merely suppressed them would turn a required step into
/// an invisible one. So they pass the gate and are REPORTED, loudly, every time.
const ABSENT_BUT_MUST_BE_REESTABLISHED: &[(&str, &str)] = &[(
    "trusted_mrenclaves.sealed",
    "the GOVERNED MRENCLAVE ALLOWLIST (legacy mode: this file). Not migrated, by design: in \
     legacy mode each enclave generation starts trusting only SELF, and admits any OTHER \
     measurement only through a new owner-signed governance descriptor (auditor ruling \
     2026-11-03, fresh trust per generation). Do NOT add this file to Path-A's section table: \
     carrying this file forward would hand the previous generation's trust to the new one. \
     Nothing breaks: SELF is always implicitly admitted, so the cluster cannot lock itself out, \
     and a node joining with the SAME measurement is admitted without any allowlist. Both \
     purposes that consult the allowlist (PATHA_TARGET, NODE_BOOTSTRAP) lose only the ability \
     to admit a DIFFERENT measurement until the owner governs one. The allowlist epoch chain \
     likewise restarts at its genesis state in each generation. Re-governing after promotion is \
     an OPTIONAL, owner-signed step; the next bump admits its own target as always. In log mode \
     this file is not the allowlist: the allowlist is replicated log state, carried inside the \
     migrated perp_log, and it changes only through an owner-signed allowlist entry the members \
     apply (E9, log kind 13; orchestrator log-allowlist-build / log-allowlist-propose), never by \
     re-governing a single node.",
)];

/// What a sound migration nonetheless leaves for the operator to redo, with why.
///
/// Separate from the verdict on purpose: these do not make a migration unsound, and folding
/// them into the Err would train an operator to override a gate that is correctly refusing
/// other things. They are returned so the CALLER has to print them.
pub fn boot_followups(p: &BootProof) -> Vec<String> {
    p.missing_from_new
        .iter()
        .filter_map(|n| {
            ABSENT_BUT_MUST_BE_REESTABLISHED
                .iter()
                .find(|(name, _)| *name == n.as_str())
                .map(|(name, why)| format!("{name} was NOT carried by the migration: {why}"))
        })
        .collect()
}

/// The verdict, PURE and separate from the I/O above so every branch can be probed without a
/// cluster. Ok(()) means step 5a passed; Err carries what an operator must read.
pub fn judge_boot_proof(p: &BootProof, view_format_change: bool) -> Result<(), String> {
    // Order matters: the "nothing to boot on" case must be caught BEFORE the came-back check,
    // or an empty NEW that starts fine would report a PASS. That is the can't-discriminate
    // shape, and it is the exact failure this whole function exists to refuse.
    if p.sealed_files_before <= 1 {
        return Err(format!(
            "nothing to boot ON: {} sealed file(s) in NEW's accounts dir. A migrated set is ~180 \
             files. An empty NEW boots perfectly happily, so a PASS here would mean nothing.",
            p.sealed_files_before
        ));
    }
    if !p.came_back {
        return Err(match &p.load_refusal {
            Some(line) => format!(
                "NEW did NOT come back with the migrated set present, and refused in its own \
                 words: {line}. For β18 this is the gate working: the section stamp is verified \
                 at STARTUP LOAD and a mismatch is a refusal to boot by design."
            ),
            None => "NEW did NOT come back with the migrated set present, and printed no refusal \
                     sentence. Read NEW's enclave.log before anything else."
                .to_string(),
        });
    }
    if p.sealed_files_after != p.sealed_files_before {
        return Err(format!(
            "the sealed set CHANGED across the boot: {} files before, {} after. A load reads the \
             set; it must not consume or rewrite it.",
            p.sealed_files_before, p.sealed_files_after
        ));
    }
    if let Some(line) = &p.load_refusal {
        return Err(format!(
            "NEW came back BUT printed a refusal on this boot: {line}. A live port is not a \
             loaded state."
        ));
    }
    let unexplained: Vec<&String> = p
        .missing_from_new
        .iter()
        .filter(|n| !MAY_BE_ABSENT_FROM_NEW.contains(&n.as_str()))
        .filter(|n| !is_write_only_baseline_marker(n))
        .filter(|n| {
            !ABSENT_BUT_MUST_BE_REESTABLISHED
                .iter()
                .any(|(name, _)| *name == n.as_str())
        })
        .collect();
    if !unexplained.is_empty() {
        return Err(format!(
            "the migration did not carry {} sealed file(s) that OLD holds and nothing explains: \
             {:?}. The file COUNT cannot catch this — OLD holds 183 and a rehearsal wrote 182, \
             and the difference is the whole question. If an `.account` file is in that list the \
             ceremony would lose an operator's pool material.",
            unexplained.len(),
            unexplained
        ));
    }
    if !p.manifest_rewritten_on_boot {
        return Err(
            "NEW came back and printed no refusal, but its startup load did not rewrite \
             migration_manifest.sealed on this boot — so it may have booted WITHOUT verifying \
             and adopting the migrated state. That reads identically to success from the \
             outside, which is why this check exists."
                .to_string(),
        );
    }
    if let Some(c) = &p.log_carry {
        judge_log_carry(c, view_format_change)?;
    }
    Ok(())
}

/// The number of LOGICAL files in a directory (see [`logical_file_names`]).
fn count_files(dir: &str) -> usize {
    logical_file_names(&file_names(dir)).len()
}

/// The logical state a listing stands for: an enclave on the incremental sealed-state store keeps
/// each chunk in an `.a` and/or `.b` slot and meta + log inside `s<sh>_perp_manifest.sealed`, so
/// its physical names differ from the legacy names the Path-A composite carries. OLD may hold
/// both slots of a chunk where an upgraded NEW holds one, and NEW's first save after the import
/// replaces the imported legacy names with slots and a manifest. Comparing or counting physical
/// names would report all of that as missing / extra / a changed set; the logical names do not
/// move. Sorted, each once.
fn logical_file_names(names: &[String]) -> Vec<String> {
    crate::path_a_capacity::logical_set(names.iter())
        .into_iter()
        .collect()
}

/// `missing_from_new` / `extra_in_new`, over logical state.
fn compare_logical(old_names: &[String], new_names: &[String]) -> (Vec<String>, Vec<String>) {
    let old = crate::path_a_capacity::logical_set(old_names.iter());
    let new = crate::path_a_capacity::logical_set(new_names.iter());
    (
        old.difference(&new).cloned().collect(),
        new.difference(&old).cloned().collect(),
    )
}

/// Sorted file names in a directory; empty when it cannot be read. Directories are skipped,
/// so `.dcap-helper` does not count as sealed state.
///
/// In-flight writes are skipped too, never sealed state. There are two layers of them: the
/// chunked save writes every part as `<name>.new` and renames them all to `.sealed`, and the
/// host's atomic file write (`ocall_save_to_file`, libapp/src/ocalls.cpp) writes `<name>.tmp`,
/// fsyncs and renames — so `x.new.tmp` and `x.sealed.tmp` occur as well. OLD keeps running and
/// saving during the dry run, so a listing taken mid-save would otherwise report an in-flight
/// file as "missing from NEW" and fail a sound migration (node-1, 2026-11-04:
/// `s0_perp_txhashes_10.new.tmp`).
fn file_names(dir: &str) -> Vec<String> {
    let mut v: Vec<String> = match std::fs::read_dir(dir) {
        Ok(entries) => entries
            .flatten()
            .filter(|e| e.path().is_file())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| !n.ends_with(".new") && !n.ends_with(".tmp"))
            .collect(),
        Err(_) => Vec::new(),
    };
    v.sort();
    v
}

/// Runbook §3 step 5a — BOOT the new enclave on migrated state, during the dry run.
///
/// WHY THIS FUNCTION HAD TO EXIST. The dry run proved export → import → the M3 durability
/// self-check, and that self-check unseals INSIDE the already-running NEW process. It never
/// exercised the STARTUP LOAD path. Then `reset_new_side_after_dry_run` deleted the migrated
/// set and restarted NEW onto an EMPTY directory — so the only restart in the whole rehearsal
/// booted on nothing. The runbook asserted the dry run included step 5a; the implementation
/// did the opposite, and nothing said so.
///
/// For β18 that gap is the whole risk: the change under test IS a startup-load check (the
/// section stamp keyed on save_seq), and a stamp mismatch is a refusal to boot BY DESIGN. The
/// one thing that could refuse was the one thing never exercised.
///
/// So this runs BEFORE the reset, while the migrated set is still on disk, and it is ordered
/// that way deliberately: the reset is what makes the real ceremony start clean, and it must
/// not happen until the boot it would erase has been proven.
pub async fn boot_new_on_migrated_state(
    new: EnclaveSlot,
    new_port: u16,
    old: EnclaveSlot,
    old_port: u16,
    cut: Option<&crate::path_a_ceremony::LogCut>,
) -> Result<BootProof> {
    let accounts_dir = format!("{}/accounts", new.deploy_dir);
    let log_path = format!("{}/enclave.log", new.deploy_dir);

    let sealed_files_before = count_files(&accounts_dir);
    // Only the lines THIS boot writes are evidence. Starting the scan at the current length
    // keeps an earlier boot's marker — or an earlier refusal — from being read as this one's.
    let log_offset = std::fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0);

    info!(
        sealed_files_before,
        unit = new.unit,
        "step 5a: restarting NEW to BOOT it on the migrated state"
    );
    let manifest_path = format!("{accounts_dir}/{MIGRATION_MANIFEST_FILE}");
    sudo_systemctl(&["stop", new.unit]).await?;
    // The import's process is gone (systemctl stop returns once it has exited), so any write
    // to the manifest from here on is the restarted enclave's.
    let stopped_at = SystemTime::now();
    sudo_systemctl(&["start", new.unit]).await?;

    // A refusal to boot is an EXPECTED outcome here, not an error: it is what a β18 stamp
    // mismatch looks like. So a timeout is captured as `came_back: false` and judged, never
    // propagated as a transport failure that would hide the finding.
    let mrenclave_after = curl_version_with_retry(new_port, Duration::from_secs(60))
        .await
        .ok();
    let came_back = mrenclave_after.is_some();
    let sealed_files_after = count_files(&accounts_dir);

    let fresh = std::fs::read(&log_path)
        .map(|b| String::from_utf8_lossy(&b[(log_offset as usize).min(b.len())..]).to_string())
        .unwrap_or_default();
    let post_migration_marker = fresh.contains("migration manifest verified");
    // The startup load runs before the server answers, so by the time /version did the rewrite
    // is on disk; a short wait only absorbs a slow filesystem, it cannot make a missing write
    // appear.
    let mut manifest_rewritten_on_boot = false;
    if came_back {
        for _ in 0..10 {
            if written_after(&manifest_path, stopped_at) {
                manifest_rewritten_on_boot = true;
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
    let log_carry = match cut {
        None => None,
        Some(c) => Some(LogCarry {
            cut_seq: c.seq,
            cut_chain_hash: c.chain_hash.iter().map(|b| format!("{b:02x}")).collect(),
            old: read_log_snapshot(old_port, Duration::from_secs(5)).await,
            new: if came_back {
                read_log_snapshot(new_port, Duration::from_secs(30)).await
            } else {
                None
            },
        }),
    };
    let load_refusal = fresh
        .lines()
        .find(|l| l.contains("FATAL") || l.contains("perpLoadState failed"))
        .map(|l| l.trim().to_string());

    // WHAT the migration carried, not just how much. Compared against OLD's live dir rather
    // than a recorded baseline, so it cannot drift out of date.
    let old_names = file_names(&format!("{}/accounts", old.deploy_dir));
    let new_names = file_names(&accounts_dir);
    let (missing_from_new, extra_in_new) = compare_logical(&old_names, &new_names);

    let proof = BootProof {
        sealed_files_before,
        sealed_files_after,
        came_back,
        mrenclave_after,
        post_migration_marker,
        manifest_rewritten_on_boot,
        log_carry,
        load_refusal,
        missing_from_new,
        extra_in_new,
    };
    info!(?proof, "step 5a: boot proof");
    Ok(proof)
}

/// REQ-β4.2 Part C — reset the NEW enclave to empty after a dry-run rehearsal,
/// so the subsequent REAL ceremony starts clean. A dry-run's import populated
/// `{DEPLOY_DIR_NEW}/accounts` and loaded that state into NEW's memory; stop
/// NEW, clear the scratch sealed files, restart so it boots empty — the same
/// empty NEW the side-by-side deploy produced. OLD is NEVER touched (it stayed
/// byte-for-byte inert through the dry-run — the export skipped the durable
/// nonce record + pending-migration arming). Only the NEW side is reset.
pub async fn reset_new_side_after_dry_run(new: EnclaveSlot) -> Result<()> {
    let accounts_dir = format!("{}/accounts", new.deploy_dir);
    info!(
        unit = new.unit,
        "dry-run cleanup: stopping NEW to reset it to empty state"
    );
    sudo_systemctl(&["stop", new.unit]).await?;

    // The accounts/ subdir holds ONLY sealed migration state (config.json,
    // perp.pem etc. live one level up in perp-next/). Remove every file in it —
    // the rehearsal's resealed import — leaving an empty dir for the real run.
    let mut removed = 0usize;
    if let Ok(entries) = std::fs::read_dir(&accounts_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() {
                std::fs::remove_file(&p)
                    .with_context(|| format!("remove dry-run scratch file {p:?}"))?;
                removed += 1;
            }
        }
    }
    info!(
        removed_files = removed,
        unit = new.unit,
        "dry-run cleanup: cleared NEW scratch accounts; restarting NEW"
    );
    sudo_systemctl(&["start", new.unit]).await?;
    Ok(())
}

// ── Pre-flight helpers ────────────────────────────────────────────

async fn preflight_old_running() -> Result<()> {
    let out = Command::new("systemctl")
        .args(["is-active", ENCLAVE_UNIT])
        .output()
        .await
        .context("spawn systemctl is-active")?;
    let state = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if state != "active" {
        bail!(
            "OLD enclave service {ENCLAVE_UNIT} is not active (state={state}). \
             Path A side-by-side deploy requires a live OLD enclave to migrate state from. \
             If you are bootstrapping a fresh node, use plain `node-deploy` (without --side-by-side) instead."
        );
    }
    Ok(())
}

fn preflight_new_unit_exists() -> Result<()> {
    let unit_path = format!("/etc/systemd/system/{ENCLAVE_UNIT_NEW}.service");
    if !Path::new(&unit_path).exists() {
        bail!(
            "NEW enclave systemd unit not found at {unit_path}. \
             Operator must pre-stage this unit before --side-by-side deploy. \
             Sample unit ships in docs/path-a-runbook (commit 11). \
             Refusing to deploy artefacts without a way to start them."
        );
    }
    Ok(())
}

/// Files that are the node's OWN provisioned identity, not migration state: the NEW
/// enclave's `config.json` (its port / accounts dir / cert path) and its per-node TLS
/// `perp.pem`. They are NOT installed by this deploy, and `perp-dex-server` refuses to
/// start without config.json — so demanding a strictly-empty directory forced the
/// operator to delete them, watch the deploy fail its own [4/4] health check, then
/// restore and restart by hand. Two migrations hit that dance. Tolerate exactly these
/// two; everything else (stale binaries, a populated accounts/, prior scratch state)
/// still fails closed, which is the property the check exists for.
const NEW_DIR_PRESERVED: [&str; 2] = ["config.json", "perp.pem"];

fn preflight_new_dir_clean() -> Result<()> {
    dir_holds_only_node_identity(Path::new(DEPLOY_DIR_NEW))
}

/// The real predicate, taking the path so it is testable. The previous tests inlined a
/// copy of it "to avoid the const-path coupling" and therefore asserted nothing about the
/// function that actually runs before a migration.
fn dir_holds_only_node_identity(p: &Path) -> Result<()> {
    if !p.exists() {
        return Ok(());
    }
    let mut unexpected: Vec<String> = Vec::new();
    for entry in std::fs::read_dir(p).with_context(|| format!("read_dir {}", p.display()))? {
        let name = entry
            .with_context(|| format!("read_dir entry in {}", p.display()))?
            .file_name()
            .to_string_lossy()
            .into_owned();
        if !NEW_DIR_PRESERVED.contains(&name.as_str()) {
            unexpected.push(name);
        }
    }
    if !unexpected.is_empty() {
        unexpected.sort();
        bail!(
            "NEW deploy dir {} holds state that is not this node's provisioned identity: {}. \
             Either a prior --side-by-side attempt left state behind, or the path is in \
             unexpected use. Operator must inspect + remove those entries (keeping config.json \
             and perp.pem) before retrying.",
            p.display(),
            unexpected.join(", ")
        );
    }
    Ok(())
}

async fn preflight_new_port_free() -> Result<()> {
    use tokio::net::TcpListener;
    let bind_addr = format!("127.0.0.1:{ENCLAVE_PORT_NEW}");
    match TcpListener::bind(&bind_addr).await {
        Ok(listener) => {
            drop(listener);
            Ok(())
        }
        Err(e) => bail!(
            "port {ENCLAVE_PORT_NEW} is not available for NEW enclave (bind {bind_addr} failed: {e}). \
             Stop the conflicting process before --side-by-side deploy."
        ),
    }
}

// ── Helpers shared with side-by-side path ─────────────────────────

/// Match a path's owner to its parent's owner via shell `chown`.
/// Best-effort: failure is logged, not fatal — the operator will see
/// a permission error later and can chown manually. Same posture as
/// the OLD-path chown in backup_existing.
fn chown_to_parent(target: &str) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let parent = match Path::new(target).parent() {
            Some(p) => p,
            None => return,
        };
        let parent_meta = match std::fs::metadata(parent) {
            Ok(m) => m,
            Err(_) => return,
        };
        let curr_meta = match std::fs::metadata(target) {
            Ok(m) => m,
            Err(_) => return,
        };
        if curr_meta.uid() == parent_meta.uid() && curr_meta.gid() == parent_meta.gid() {
            return;
        }
        let status = std::process::Command::new("chown")
            .arg(format!("{}:{}", parent_meta.uid(), parent_meta.gid()))
            .arg(target)
            .status();
        match status {
            Ok(s) if s.success() => {
                info!(target = %target, uid = parent_meta.uid(), "chown'd to parent dir owner");
            }
            Ok(s) => {
                tracing::warn!(target = %target, status = ?s.code(), "chown to parent failed");
            }
            Err(e) => {
                tracing::warn!(target = %target, "chown to parent failed: {e}");
            }
        }
    }
    #[cfg(not(unix))]
    let _ = target;
}

/// curl /version on the given port; retry until either MRENCLAVE
/// returns or budget elapses. NEW enclave's first start can take a
/// few seconds (libsgx + DCAP init).
/// The migration manifest's file name in an accounts dir (path_a.cpp MIGRATION_MANIFEST_FILENAME).
const MIGRATION_MANIFEST_FILE: &str = "migration_manifest.sealed";

/// True when `path` exists and was last modified strictly after `t`.
fn written_after(path: &str, t: SystemTime) -> bool {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .map(|m| m > t)
        .unwrap_or(false)
}

/// GET a JSON route of the local enclave; `None` on any failure.
async fn curl_json(port: u16, path: &str) -> Option<serde_json::Value> {
    let url = format!("https://localhost:{port}{path}");
    let o = Command::new("curl")
        .args(["-k", "-s", "--max-time", "5", &url])
        .output()
        .await
        .ok()?;
    if !o.status.success() {
        return None;
    }
    serde_json::from_slice(&o.stdout).ok()
}

/// One read of an enclave's log head, view digest and allowlist head. `None` when the log is
/// off or any field is missing.
async fn read_log_snapshot_once(port: u16) -> Option<LogSnapshot> {
    let h = curl_json(port, "/v1/perp/log/head").await?;
    if h["on"].as_bool() != Some(true) {
        return None;
    }
    let v = curl_json(port, "/v1/perp/log/view").await?;
    let a = curl_json(port, "/v1/admin/mrenclaves/status").await?;
    Some(LogSnapshot {
        seq: h["seq"].as_u64()?,
        chain_hash: h["chain_hash"].as_str()?.to_string(),
        view_digest: v["digest"].as_str()?.to_string(),
        allowlist_epoch: a["allowlist_epoch"].as_u64()?,
        allowlist_digest: a["allowlist_digest"].as_str()?.to_string(),
    })
}

/// Retried until one complete read or the budget runs out. It retries READING, never comparing:
/// the first complete snapshot is the one judged.
async fn read_log_snapshot(port: u16, budget: Duration) -> Option<LogSnapshot> {
    let start = SystemTime::now();
    loop {
        if let Some(s) = read_log_snapshot_once(port).await {
            return Some(s);
        }
        if SystemTime::now().duration_since(start).unwrap_or_default() >= budget {
            return None;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

async fn curl_version_with_retry(port: u16, budget: Duration) -> Result<String> {
    let url = format!("https://localhost:{port}/version");
    let start = SystemTime::now();
    let mut last_err: Option<String> = None;
    loop {
        let elapsed = SystemTime::now().duration_since(start).unwrap_or_default();
        if elapsed >= budget {
            bail!(
                "curl /version on port {port} failed after {:?}. last error: {}",
                budget,
                last_err.unwrap_or_else(|| "(none)".into())
            );
        }
        let out = Command::new("curl")
            .args(["-k", "-s", "--max-time", "5", &url])
            .output()
            .await;
        match out {
            Ok(o) if o.status.success() => {
                match serde_json::from_slice::<serde_json::Value>(&o.stdout) {
                    Ok(v) => {
                        if let Some(mre) = v["mrenclave"].as_str() {
                            return Ok(mre.to_string());
                        }
                        last_err = Some("mrenclave field missing on /version response".into());
                    }
                    Err(e) => last_err = Some(format!("parse /version JSON: {e}")),
                }
            }
            Ok(o) => {
                last_err = Some(format!(
                    "curl status {:?} stderr={}",
                    o.status.code(),
                    String::from_utf8_lossy(&o.stderr).trim()
                ));
            }
            Err(e) => last_err = Some(format!("spawn curl: {e}")),
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

#[cfg(test)]
mod tests {
    fn good_proof() -> BootProof {
        BootProof {
            sealed_files_before: 182,
            sealed_files_after: 182,
            came_back: true,
            mrenclave_after: Some("367cabb2".repeat(8)),
            post_migration_marker: false,
            manifest_rewritten_on_boot: true,
            log_carry: Some(good_carry()),
            load_refusal: None,
            missing_from_new: vec![],
            extra_in_new: vec!["migration_manifest.sealed".into()],
        }
    }

    fn snap() -> LogSnapshot {
        LogSnapshot {
            seq: 48805,
            chain_hash: "cb".repeat(32),
            view_digest: "9a".repeat(32),
            allowlist_epoch: 1,
            allowlist_digest: "af".repeat(32),
        }
    }

    fn good_carry() -> LogCarry {
        LogCarry {
            cut_seq: 48805,
            cut_chain_hash: "cb".repeat(32),
            old: Some(snap()),
            new: Some(snap()),
        }
    }

    #[test]
    fn a_boot_on_the_migrated_set_that_verified_the_manifest_passes() {
        assert!(judge_boot_proof(&good_proof(), false).is_ok());
    }

    #[test]
    fn an_empty_new_booting_fine_is_not_a_pass() {
        // THE case this function exists for, and the reason the emptiness check is FIRST.
        // Before step 5a existed, the only restart in the rehearsal happened after the reset
        // had deleted the migrated set — so NEW came up clean, answered /version, and anything
        // keyed on "did it come back" would have called that a pass. It proves nothing.
        for n in [0usize, 1] {
            let p = BootProof {
                sealed_files_before: n,
                came_back: true,
                ..good_proof()
            };
            let e = judge_boot_proof(&p, false).unwrap_err();
            assert!(e.contains("nothing to boot ON"), "n={n}: {e}");
        }
    }

    #[test]
    fn a_refusal_to_boot_is_reported_as_the_gate_working() {
        // For β18 this is the EXPECTED shape of a bad stamp, so the message has to say so
        // rather than read like a transport failure.
        let p = BootProof {
            came_back: false,
            load_refusal: Some("FATAL: sealed perp state present but failed to load".into()),
            ..good_proof()
        };
        let e = judge_boot_proof(&p, false).unwrap_err();
        assert!(e.contains("FATAL"), "{e}");
        assert!(e.contains("refusal to boot by design"), "{e}");
    }

    #[test]
    fn a_silent_failure_to_come_back_points_at_the_log() {
        let p = BootProof {
            came_back: false,
            load_refusal: None,
            ..good_proof()
        };
        let e = judge_boot_proof(&p, false).unwrap_err();
        assert!(e.contains("enclave.log"), "{e}");
    }

    #[test]
    fn a_boot_that_changed_the_sealed_set_fails() {
        // A load READS the set. If the count moved, something rewrote or consumed it, and
        // whatever the next step would migrate is no longer what was just proven.
        let p = BootProof {
            sealed_files_after: 181,
            ..good_proof()
        };
        let e = judge_boot_proof(&p, false).unwrap_err();
        assert!(e.contains("CHANGED across the boot"), "{e}");
    }

    #[test]
    fn a_live_port_with_a_refusal_in_the_log_is_not_a_pass() {
        let p = BootProof {
            came_back: true,
            load_refusal: Some("Error: perpLoadState failed (ret=-33)".into()),
            ..good_proof()
        };
        let e = judge_boot_proof(&p, false).unwrap_err();
        assert!(e.contains("A live port is not a loaded state"), "{e}");
    }

    #[test]
    fn coming_back_without_the_boot_time_manifest_rewrite_is_not_a_pass() {
        // The discriminating assertion: an enclave that ignored the set boots happily. From
        // outside, identical to success. Its startup load did not rewrite the manifest.
        let p = BootProof {
            manifest_rewritten_on_boot: false,
            post_migration_marker: true, // the printed line alone does not pass it either
            ..good_proof()
        };
        let e = judge_boot_proof(&p, false).unwrap_err();
        assert!(
            e.contains("did not rewrite migration_manifest.sealed"),
            "{e}"
        );
    }

    #[test]
    fn a_production_boot_without_the_info_line_passes_on_its_own_evidence() {
        // 2026-12-15, the first Path-A dry run of a DEBUG=0 enclave: the INFO line is compiled
        // out, so a check keyed on it refused every sound production migration.
        let p = BootProof {
            post_migration_marker: false,
            ..good_proof()
        };
        assert!(judge_boot_proof(&p, false).is_ok());
    }

    #[test]
    fn log_mode_new_with_no_log_is_not_a_pass() {
        let p = BootProof {
            log_carry: Some(LogCarry {
                new: None,
                ..good_carry()
            }),
            ..good_proof()
        };
        let e = judge_boot_proof(&p, false).unwrap_err();
        assert!(e.contains("NEW serves no replicated-log state"), "{e}");
    }

    #[test]
    fn log_mode_unreadable_old_is_not_a_pass() {
        let p = BootProof {
            log_carry: Some(LogCarry {
                old: None,
                ..good_carry()
            }),
            ..good_proof()
        };
        let e = judge_boot_proof(&p, false).unwrap_err();
        assert!(
            e.contains("OLD's replicated-log state could not be read"),
            "{e}"
        );
    }

    #[test]
    fn log_mode_new_off_the_cut_is_not_a_pass() {
        for new in [
            LogSnapshot {
                seq: 48804,
                ..snap()
            },
            LogSnapshot {
                chain_hash: "00".repeat(32),
                ..snap()
            },
        ] {
            let p = BootProof {
                log_carry: Some(LogCarry {
                    new: Some(new.clone()),
                    old: Some(new),
                    ..good_carry()
                }),
                ..good_proof()
            };
            let e = judge_boot_proof(&p, false).unwrap_err();
            assert!(e.contains("not on the migrated state"), "{e}");
        }
    }

    #[test]
    fn log_mode_view_or_allowlist_differing_from_old_is_not_a_pass() {
        for new in [
            LogSnapshot {
                view_digest: "00".repeat(32),
                ..snap()
            },
            LogSnapshot {
                allowlist_epoch: 0,
                ..snap()
            },
            LogSnapshot {
                allowlist_digest: "00".repeat(32),
                ..snap()
            },
        ] {
            let p = BootProof {
                log_carry: Some(LogCarry {
                    new: Some(new),
                    ..good_carry()
                }),
                ..good_proof()
            };
            let e = judge_boot_proof(&p, false).unwrap_err();
            assert!(e.contains("differs from OLD's at the cut"), "{e}");
        }
    }

    #[test]
    fn a_declared_view_format_change_accepts_only_a_different_view_digest() {
        let other_view = LogSnapshot {
            view_digest: "00".repeat(32),
            ..snap()
        };
        let p = BootProof {
            log_carry: Some(LogCarry {
                new: Some(other_view.clone()),
                ..good_carry()
            }),
            ..good_proof()
        };
        let e = judge_boot_proof(&p, false).unwrap_err();
        assert!(e.contains("view_digest_format_change"), "{e}");
        assert!(judge_boot_proof(&p, true).is_ok());
        // Unchanged digests still pass with the flag set.
        assert!(judge_boot_proof(&good_proof(), true).is_ok());
        // The flag waives nothing else: the allowlist head and the log head must still match.
        for new in [
            LogSnapshot {
                allowlist_epoch: 0,
                ..other_view.clone()
            },
            LogSnapshot {
                allowlist_digest: "00".repeat(32),
                ..other_view.clone()
            },
        ] {
            let p = BootProof {
                log_carry: Some(LogCarry {
                    new: Some(new),
                    ..good_carry()
                }),
                ..good_proof()
            };
            let e = judge_boot_proof(&p, true).unwrap_err();
            assert!(e.contains("differs from OLD's at the cut"), "{e}");
        }
        for new in [
            LogSnapshot {
                seq: 48804,
                ..other_view.clone()
            },
            LogSnapshot {
                chain_hash: "00".repeat(32),
                ..other_view.clone()
            },
        ] {
            let p = BootProof {
                log_carry: Some(LogCarry {
                    new: Some(new),
                    ..good_carry()
                }),
                ..good_proof()
            };
            let e = judge_boot_proof(&p, true).unwrap_err();
            assert!(e.contains("not on the migrated state"), "{e}");
        }
        // And a boot that did not consume the manifest still fails, whatever the flag says.
        let p = BootProof {
            manifest_rewritten_on_boot: false,
            log_carry: Some(LogCarry {
                new: Some(other_view),
                ..good_carry()
            }),
            ..good_proof()
        };
        assert!(judge_boot_proof(&p, true).is_err());
    }

    #[test]
    fn legacy_mode_needs_no_log_carry() {
        let p = BootProof {
            log_carry: None,
            ..good_proof()
        };
        assert!(judge_boot_proof(&p, false).is_ok());
    }

    #[test]
    fn written_after_reads_the_file_mtime() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join(MIGRATION_MANIFEST_FILE);
        let f = f.to_str().unwrap().to_string();
        let before = SystemTime::now() - Duration::from_secs(5);
        assert!(!written_after(&f, before), "an absent file was not written");
        std::fs::write(&f, b"x").unwrap();
        assert!(written_after(&f, before));
        let later = SystemTime::now() + Duration::from_secs(5);
        assert!(
            !written_after(&f, later),
            "a write before the stop does not count"
        );
    }

    #[test]
    fn a_sealed_file_the_migration_did_not_carry_fails_the_boot() {
        // The question the file COUNT cannot answer. OLD holds 183 and the rehearsal wrote
        // 182; if the one left behind is a node's own pool account, the ceremony loses the
        // operator's key material — and that has to surface BEFORE the irreversible step.
        let p = BootProof {
            missing_from_new: vec!["0x85f9f80f55e208f372448558e02a548ea76fa80c.account".into()],
            ..good_proof()
        };
        let e = judge_boot_proof(&p, false).unwrap_err();
        assert!(e.contains("did not carry"), "{e}");
        assert!(
            e.contains(".account"),
            "the name must be in the message: {e}"
        );
    }

    #[test]
    fn the_legitimately_absent_names_do_not_fail_it() {
        // THE DIRECTION THAT MATTERS for a fail-closed check: a false reject refuses a sound
        // migration, and an operator who meets one learns to bypass the check. NEW keeps its
        // own replay set, and OLD's retired-marker is never carried forward.
        for name in ["recent_nonces.sealed", "path_a_retired.sealed"] {
            let p = BootProof {
                missing_from_new: vec![name.into()],
                ..good_proof()
            };
            assert!(
                judge_boot_proof(&p, false).is_ok(),
                "{name} is explained and must not fail the boot"
            );
        }
        // Both at once, still fine.
        let p = BootProof {
            missing_from_new: vec![
                "recent_nonces.sealed".into(),
                "path_a_retired.sealed".into(),
            ],
            ..good_proof()
        };
        assert!(judge_boot_proof(&p, false).is_ok());
    }

    #[test]
    fn the_governed_allowlist_not_being_carried_passes_but_is_reported() {
        // Not migrated BY DESIGN (auditor ruling 2026-11-03, fresh trust per generation). It
        // must not fail an otherwise sound migration — SELF is always implicitly admitted — and
        // it must not pass silently either.
        let p = BootProof {
            missing_from_new: vec!["trusted_mrenclaves.sealed".into()],
            ..good_proof()
        };
        assert!(
            judge_boot_proof(&p, false).is_ok(),
            "it must not fail an otherwise sound migration"
        );
        let f = boot_followups(&p);
        assert_eq!(f.len(), 1, "and it must NOT pass silently: {f:?}");
        assert!(f[0].contains("GOVERNED MRENCLAVE ALLOWLIST"), "{:?}", f[0]);
        assert!(
            f[0].contains("by design"),
            "the omission is a decision: {:?}",
            f[0]
        );
        // The earlier text called this an omission and pointed at fixing the section table,
        // i.e. carrying the allowlist forward. That is the regression the ruling forbids, so
        // the text must now say the opposite and the old pointer must not come back.
        assert!(
            f[0].contains("Do NOT add this file to Path-A's section table"),
            "the forbidden fix must be named as forbidden: {:?}",
            f[0]
        );
        assert!(
            !f[0].contains("fix the section table") && !f[0].contains("omission rather than"),
            "the old pointer toward migrating the allowlist must not survive: {:?}",
            f[0]
        );
        assert!(
            f[0].contains("OPTIONAL"),
            "re-governing is not mandatory: {:?}",
            f[0]
        );
        assert!(
            !f[0].contains("MANDATORY after promotion"),
            "the retracted claim must not survive in the text: {:?}",
            f[0]
        );
        // In log mode the allowlist is log state: carried with perp_log and changed only by an
        // allowlist entry (E9, kind 13). The legacy text must not read as the rule for log mode.
        assert!(
            f[0].contains("legacy mode") && f[0].contains("In log mode"),
            "the scope is named: {:?}",
            f[0]
        );
        assert!(
            f[0].contains("carried inside the migrated perp_log") && f[0].contains("kind 13"),
            "log mode carries the allowlist and admits through E9: {:?}",
            f[0]
        );
    }

    #[test]
    fn a_clean_migration_leaves_no_followups() {
        assert!(boot_followups(&good_proof()).is_empty());
    }

    #[test]
    fn the_two_absence_lists_stay_disjoint() {
        // THE INVARIANT THAT KEEPS THE REMINDER ALIVE. Moving a name from the reported list into
        // the silent one would make a required follow-up vanish without a single line changing
        // behaviour visibly — the suppression failure mode, arriving as a tidy-up.
        for (name, _) in ABSENT_BUT_MUST_BE_REESTABLISHED {
            assert!(
                !MAY_BE_ABSENT_FROM_NEW.contains(name),
                "{name} is in BOTH lists: the silent one wins and the follow-up disappears"
            );
        }
    }

    #[test]
    fn a_reported_absence_does_not_hide_an_unexplained_one() {
        let p = BootProof {
            missing_from_new: vec![
                "trusted_mrenclaves.sealed".into(),
                "s0_perp_meta.sealed".into(),
            ],
            ..good_proof()
        };
        let e = judge_boot_proof(&p, false).unwrap_err();
        assert!(e.contains("s0_perp_meta.sealed"), "{e}");
        assert!(
            !e.contains("trusted_mrenclaves"),
            "the reported one must not be blamed: {e}"
        );
        assert!(e.contains("did not carry 1 sealed file"), "{e}");
    }

    #[test]
    fn an_explained_absence_does_not_hide_an_unexplained_one() {
        // The exemption filters, it does not short-circuit: a list containing both must still
        // fail, and must name ONLY the unexplained member.
        let p = BootProof {
            missing_from_new: vec!["recent_nonces.sealed".into(), "s0_perp_meta.sealed".into()],
            ..good_proof()
        };
        let e = judge_boot_proof(&p, false).unwrap_err();
        assert!(e.contains("s0_perp_meta.sealed"), "{e}");
        assert!(
            !e.contains("recent_nonces"),
            "an explained name must not be reported: {e}"
        );
        assert!(
            e.contains("did not carry 1 sealed file"),
            "count must be of UNEXPLAINED: {e}"
        );
    }

    #[test]
    fn extra_files_in_new_are_reported_but_do_not_fail() {
        // NEW writes a fresh migration manifest that OLD's set did not have. Failing on extras
        // would reject every sound migration.
        let p = BootProof {
            extra_in_new: vec!["migration_manifest.sealed".into(), "whatever.sealed".into()],
            ..good_proof()
        };
        assert!(judge_boot_proof(&p, false).is_ok());
    }

    #[test]
    fn the_emptiness_check_is_ordered_before_the_came_back_check() {
        // Order is load-bearing, not stylistic. With the checks swapped, an empty NEW that
        // came back would be judged on `came_back` and pass. Asserted as an ORDER property:
        // a proof that is bad in BOTH ways must report the emptiness, because that is the one
        // that makes the rest of the verdict meaningless.
        let p = BootProof {
            sealed_files_before: 0,
            sealed_files_after: 0,
            came_back: false,
            post_migration_marker: false,
            load_refusal: Some("FATAL: something".into()),
            ..good_proof()
        };
        let e = judge_boot_proof(&p, false).unwrap_err();
        assert!(
            e.contains("nothing to boot ON"),
            "emptiness must win the race: {e}"
        );
    }

    use super::*;
    use std::io::Write;

    #[test]
    fn manifest_parses_canonical_layout() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        writeln!(tmp, "git_sha=2c3d31f").unwrap();
        writeln!(tmp, "enclave_sha256=cebf16057ef11223").unwrap();
        writeln!(tmp, "server_sha256=7d55e6c7f2aba805").unwrap();
        writeln!(tmp, "mrenclave=4dfe899771bdb3f3").unwrap();
        let m = parse_build_manifest(tmp.path()).unwrap();
        assert_eq!(m.git_sha.as_deref(), Some("2c3d31f"));
        assert_eq!(m.mrenclave.as_deref(), Some("4dfe899771bdb3f3"));
    }

    #[test]
    fn verify_rejects_mismatched_enclave_sha() {
        let mut local = HashMap::new();
        local.insert("enclave_signed_so", "AAA".to_string());
        local.insert("perp_dex_server", "BBB".to_string());
        local.insert("orchestrator", "CCC".to_string());
        let manifest = BuildManifest {
            enclave_sha256: Some("XXX".to_string()),
            server_sha256: Some("BBB".to_string()),
            ..Default::default()
        };
        let err = verify_shas_against_manifest(&local, &manifest).unwrap_err();
        assert!(err.to_string().contains("enclave_signed_so SHA mismatch"));
    }

    #[test]
    fn verify_skips_when_manifest_absent() {
        let mut local = HashMap::new();
        local.insert("enclave_signed_so", "AAA".to_string());
        local.insert("perp_dex_server", "BBB".to_string());
        local.insert("orchestrator", "CCC".to_string());
        let manifest = BuildManifest::default();
        verify_shas_against_manifest(&local, &manifest).unwrap();
    }

    #[test]
    fn side_by_side_constants_distinct_from_old() {
        // Belt-and-braces: defend against a future refactor accidentally
        // collapsing OLD and NEW deploy targets into the same path or
        // service unit. If anyone makes them equal, this test screams.
        assert_ne!(DEPLOY_DIR, DEPLOY_DIR_NEW);
        assert_ne!(ENCLAVE_UNIT, ENCLAVE_UNIT_NEW);
        assert_ne!(ENCLAVE_PORT_NEW, 9088);
    }

    // These exercise the REAL predicate. They used to inline a copy of it and assert
    // things like `!p.exists()`, which passed no matter what the deploy actually did.

    #[test]
    fn new_dir_ok_when_missing() {
        let tmp = tempfile::tempdir().unwrap();
        dir_holds_only_node_identity(&tmp.path().join("does-not-exist")).unwrap();
    }

    #[test]
    fn new_dir_ok_when_empty() {
        let tmp = tempfile::tempdir().unwrap();
        dir_holds_only_node_identity(tmp.path()).unwrap();
    }

    #[test]
    fn new_dir_ok_with_only_node_identity() {
        // The node's own provisioned files must NOT block the deploy: perp-dex-server
        // refuses to start without config.json, so requiring their removal made the
        // deploy fail its own health check.
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("config.json"), b"{}").unwrap();
        std::fs::write(tmp.path().join("perp.pem"), b"x").unwrap();
        dir_holds_only_node_identity(tmp.path()).unwrap();
    }

    #[test]
    fn new_dir_rejects_leftover_state() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("config.json"), b"{}").unwrap();
        std::fs::create_dir(tmp.path().join("accounts")).unwrap();
        std::fs::write(tmp.path().join("enclave.signed.so"), b"x").unwrap();
        let err = dir_holds_only_node_identity(tmp.path())
            .unwrap_err()
            .to_string();
        // Names what to remove, and does NOT name the files to keep.
        assert!(err.contains("accounts"), "{err}");
        assert!(err.contains("enclave.signed.so"), "{err}");
        assert!(
            !err.contains("holds state that is not this node's provisioned identity: config.json"),
            "{err}"
        );
    }

    #[test]
    fn timestamp_is_alphabetically_sortable() {
        let ts = format_timestamp();
        if ts.len() == 15 {
            assert_eq!(&ts[8..9], "-");
        } else {
            assert!(ts.chars().all(|c| c.is_ascii_digit()), "got: {ts}");
        }
    }

    // ── Slot resolution: the dry run must act on NEW, wherever NEW is ─────────────────────

    /// The 2026-11-03 layout: the live cluster in perp-next/ on 9089, the free slot in perp/
    /// on 9088.
    fn cfg_layout(path: &str) -> Option<String> {
        match path {
            "/home/azureuser/perp/config.json" => Some(r#"{"port": 9088}"#.into()),
            "/home/azureuser/perp-next/config.json" => Some(r#"{"port": 9089}"#.into()),
            _ => None,
        }
    }

    #[test]
    fn new_on_9088_resolves_to_the_perp_slot_not_perp_next() {
        // The regression: the dry run used to stop and CLEAR perp-next/ whatever the request
        // said. With NEW on 9088 that is the live enclave.
        let new = resolve_slot_with(9088, cfg_layout).unwrap();
        assert_eq!(new.unit, "perp-dex-enclave");
        assert_eq!(new.deploy_dir, "/home/azureuser/perp");
        let old = resolve_slot_with(9089, cfg_layout).unwrap();
        assert_eq!(old.unit, "perp-dex-enclave-next");
        assert_eq!(old.deploy_dir, "/home/azureuser/perp-next");
    }

    #[test]
    fn a_port_no_slot_is_configured_for_is_refused() {
        let e = resolve_slot_with(9090, cfg_layout).unwrap_err();
        assert!(e.to_string().contains("no enclave slot"), "{e}");
        let e = resolve_slot_with(9088, |_| None).unwrap_err();
        assert!(e.to_string().contains("no enclave slot"), "{e}");
        let e = resolve_slot_with(9088, |_| Some("not json".into())).unwrap_err();
        assert!(e.to_string().contains("no enclave slot"), "{e}");
    }

    #[test]
    fn two_slots_on_one_port_is_refused() {
        let e = resolve_slot_with(9088, |_| Some(r#"{"port": 9088}"#.into())).unwrap_err();
        assert!(e.to_string().contains("more than one"), "{e}");
    }

    #[test]
    fn port_of_base_reads_the_explicit_port() {
        assert_eq!(port_of_base("https://localhost:9088").unwrap(), 9088);
        assert_eq!(port_of_base("https://localhost:9089/v1").unwrap(), 9089);
        assert!(port_of_base("https://localhost").is_err());
        assert!(port_of_base("not a url").is_err());
    }

    #[test]
    fn new_may_be_neither_old_nor_the_enclave_this_orchestrator_serves() {
        // Today's ceremony: OLD = own = 9089, NEW = 9088.
        assert!(check_migration_ports(9089, 9088, 9089).is_ok());
        // The default new base (9089) on this layout would be the live enclave itself.
        let e = check_migration_ports(9089, 9089, 9089).unwrap_err();
        assert!(e.to_string().contains("same enclave"), "{e}");
        let e = check_migration_ports(9088, 9089, 9089).unwrap_err();
        assert!(e.to_string().contains("this orchestrator serves"), "{e}");
    }

    #[test]
    fn the_write_only_baseline_marker_may_be_absent_but_nothing_else_slips_through() {
        for ok in ["s0_perp_baseline.sealed", "s12_perp_baseline.sealed"] {
            assert!(is_write_only_baseline_marker(ok), "{ok}");
        }
        for no in [
            "s_perp_baseline.sealed",
            "sx_perp_baseline.sealed",
            "perp_baseline.sealed",
            "s0_perp_baseline.sealed.bak",
            "s0_perp_baseline.new",
            "s0_perp_meta.sealed",
            "xs0_perp_baseline.sealed",
        ] {
            assert!(!is_write_only_baseline_marker(no), "{no}");
        }
        // Through the verdict: missing only the marker passes...
        let mut p = good_proof();
        p.missing_from_new = vec!["s0_perp_baseline.sealed".into()];
        assert!(judge_boot_proof(&p, false).is_ok());
        // ...and a look-alike still fails.
        p.missing_from_new = vec!["s0_perp_baseline.sealed.bak".into()];
        assert!(judge_boot_proof(&p, false).is_err());
    }

    #[test]
    fn an_enclave_save_in_flight_is_not_sealed_state() {
        // node-2, 2026-11-03: OLD was mid-save when the dry run listed its dir, so 22
        // `*.new` parts read as "missing from NEW" and a sound migration was refused.
        let dir = std::env::temp_dir().join(format!("nd-inflight-{}", std::process::id()));
        std::fs::create_dir_all(dir.join(".dcap-helper")).unwrap();
        for f in [
            "s0_perp_meta.sealed",
            "s0_perp_users_0.new",
            "s0_perp_positions_7.new",
            "s0_perp_txhashes_10.new.tmp",
            "s0_perp_meta.sealed.tmp",
        ] {
            std::fs::write(dir.join(f), b"x").unwrap();
        }
        let names = file_names(dir.to_str().unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(names, vec!["s0_perp_meta.sealed".to_string()]);
    }

    // ── logical comparison (the enclave's incremental sealed-state store, #275) ──

    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    /// A legacy OLD: meta, log, the single vaults record, chunks, plus non-perp files.
    fn legacy_old() -> Vec<String> {
        names(&[
            "0xabc.account",
            "signer_list.sealed",
            "s0_perp_meta.sealed",
            "s0_perp_log.sealed",
            "s0_perp_vaults.sealed",
            "s0_perp_users_0.sealed",
            "s0_perp_users_1.sealed",
            "s0_perp_book_0.sealed",
        ])
    }

    /// The same logical state after an upgraded NEW's first save: a manifest and `.a` slots.
    fn upgraded_new() -> Vec<String> {
        names(&[
            "0xabc.account",
            "signer_list.sealed",
            "migration_manifest.sealed",
            "s0_perp_manifest.sealed",
            "s0_perp_vaults_0.a.sealed",
            "s0_perp_users_0.a.sealed",
            "s0_perp_users_1.a.sealed",
            "s0_perp_book_0.a.sealed",
        ])
    }

    #[test]
    fn a_legacy_old_and_an_upgraded_new_hold_the_same_logical_state() {
        let (missing, extra) = compare_logical(&legacy_old(), &upgraded_new());
        assert!(missing.is_empty(), "{missing:?}");
        assert_eq!(extra, names(&["migration_manifest.sealed"]));
        let mut p = good_proof();
        p.missing_from_new = missing;
        p.extra_in_new = extra;
        assert_eq!(judge_boot_proof(&p, false), Ok(()));
    }

    #[test]
    fn b_slots_in_old_that_new_lacks_are_not_missing() {
        // OLD already on the store, with both slots of some chunks; NEW has written only `.a`.
        let mut old = upgraded_new();
        old.retain(|n| n != "migration_manifest.sealed");
        old.extend(names(&[
            "s0_perp_users_1.b.sealed",
            "s0_perp_vaults_0.b.sealed",
        ]));
        let mut new = upgraded_new();
        new.retain(|n| n != "s0_perp_users_0.a.sealed");
        new.push("s0_perp_users_0.b.sealed".into()); // and the reverse: a slot OLD lacks
        let (missing, extra) = compare_logical(&old, &new);
        assert!(missing.is_empty(), "{missing:?}");
        assert_eq!(extra, names(&["migration_manifest.sealed"]));
    }

    #[test]
    fn a_chunk_new_lacks_in_every_form_is_still_missing() {
        let mut new = upgraded_new();
        new.retain(|n| n != "s0_perp_users_1.a.sealed");
        let (missing, _) = compare_logical(&legacy_old(), &new);
        assert_eq!(missing, names(&["s0_perp_users_1.sealed"]));
        let mut p = good_proof();
        p.missing_from_new = missing;
        assert!(judge_boot_proof(&p, false).is_err());
        // and a NEW without its manifest lacks meta and log
        let mut new = upgraded_new();
        new.retain(|n| n != "s0_perp_manifest.sealed");
        let (missing, _) = compare_logical(&legacy_old(), &new);
        assert_eq!(
            missing,
            names(&["s0_perp_log.sealed", "s0_perp_meta.sealed"])
        );
    }

    #[test]
    fn the_first_save_after_the_import_does_not_change_the_logical_count() {
        // before: the imported legacy names (+ the migration manifest); after: the store's
        let mut before = legacy_old();
        before.push("migration_manifest.sealed".into());
        let after = upgraded_new();
        assert_ne!(
            before.len(),
            after.len(),
            "the fixture must differ physically"
        );
        assert_eq!(
            logical_file_names(&before).len(),
            logical_file_names(&after).len()
        );
        // mid-save both coexist: still the same logical set
        let mut both = before.clone();
        both.extend(after.clone());
        assert_eq!(logical_file_names(&both), logical_file_names(&before));
    }

    #[test]
    fn count_files_counts_logical_files_on_disk() {
        let tmp = tempfile::tempdir().unwrap();
        let mut list = upgraded_new();
        list.extend(names(&[
            "s0_perp_users_0.b.sealed",
            "s0_perp_users_1.b.sealed",
            "s0_perp_book_0.b.sealed",
        ]));
        for n in &list {
            std::fs::write(tmp.path().join(n), b"x").unwrap();
        }
        let dir = tmp.path().to_str().unwrap();
        // 11 files on disk; logically 9: two non-perp files, the migration manifest, meta and log
        // (both carried by the store manifest), vaults, users_0, users_1, book_0
        assert_eq!(list.len(), 11);
        assert_eq!(count_files(dir), 9);
        assert_eq!(
            count_files(dir),
            logical_file_names(&legacy_old()).len() + 1
        );
    }
}
