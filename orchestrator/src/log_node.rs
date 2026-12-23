//! Running the replicated log on a node: the startup decision, the watcher that keeps an unconfigured
//! node from running once its enclave is in log mode, the adapters from the follower to the enclave
//! client and the p2p channels, the follower loop, and the health it reports on `/v1/system/status`.
//!
//! Fail-closed rule: when the enclave is in log mode, this node runs only with member peers configured
//! (election and signing are open to any peer without them), the log transport enabled, and a local
//! signer (the APPLIED share is signed through it). A node missing any of these refuses to start, and a
//! running node without them exits the moment its enclave enters log mode.

use crate::log_client::{ApplyInput, Head, LogClient, LogError, Probe};
use crate::log_follower::{Alarm, Enclave, Follower, Net, ShareCheck, Step, UncheckedShare};
use crate::log_sync::{ServerInfo, SyncGate, SyncStatus, SyncVerdict};
use crate::log_transport::{LogInbound, LogOutbound, Outgoing};
use crate::log_view::{ViewBook, ViewEvent};
use crate::log_wire::{FetchKind, Parsed, ViewReport};
use anyhow::{bail, Result};
use async_trait::async_trait;
use libp2p::PeerId;
use serde::Serialize;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};

/// What this node is configured with for the log.
#[derive(Debug, Clone, Copy)]
pub struct LogConfig {
    pub member_peers: bool,
    pub store_dir: bool,
    pub signer: bool,
    /// --vault-mm or --vault-dn: the vault places orders from the node itself, outside the log.
    pub vault: bool,
}

impl LogConfig {
    fn complete(&self) -> bool {
        self.member_peers && self.store_dir && self.signer
    }

    fn missing(&self) -> String {
        let mut m = vec![];
        if !self.member_peers {
            m.push("--member-peers");
        }
        if !self.store_dir {
            m.push("--log-store-dir");
        }
        if !self.signer {
            m.push("a local signer (signers-config)");
        }
        m.join(", ")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Setup {
    /// No log here: run as before, with the watcher.
    Legacy,
    /// Run the follower.
    Follow,
}

/// Decide at startup. Refuses when the enclave is in log mode without a complete configuration, and when
/// the configuration is partial (a log store without the rest) — a half-configured node is a mistake
/// that should stop startup, not one that should be discovered at genesis.
pub fn startup_decision(p: &Probe, c: &LogConfig) -> Result<Setup> {
    match p {
        Probe::Head(h) if h.on => {
            if c.vault {
                bail!(
                    "the enclave is in replicated-log mode; refusing to start with --vault-mm/--vault-dn \
                     (the vault places orders from this node, outside the log)"
                )
            }
            if c.complete() {
                Ok(Setup::Follow)
            } else {
                bail!(
                    "the enclave is in replicated-log mode; refusing to start without {}",
                    c.missing()
                )
            }
        }
        Probe::Head(_) if c.complete() => Ok(Setup::Follow),
        Probe::Head(_) if c.store_dir => bail!(
            "--log-store-dir is set but the log configuration is incomplete: missing {}",
            c.missing()
        ),
        Probe::Head(_) => Ok(Setup::Legacy),
        Probe::Absent => {
            if c.store_dir {
                tracing::warn!("--log-store-dir is set but this enclave has no replicated log; running without it");
            }
            Ok(Setup::Legacy)
        }
    }
}

/// Read the enclave's log mode, retrying while it cannot be read; refuse when it never can — a node that
/// cannot tell whether its enclave is in log mode must not guess "no".
pub async fn probe_at_startup(
    c: &dyn ProbeSource,
    attempts: u32,
    every: Duration,
) -> Result<Probe> {
    let mut last = String::new();
    for i in 0..attempts {
        match c.probe().await {
            Ok(p) => return Ok(p),
            Err(e) => last = format!("{e:?}"),
        }
        if i + 1 < attempts {
            tokio::time::sleep(every).await;
        }
    }
    bail!("cannot read the enclave's log mode after {attempts} attempts (last: {last}); refusing to start")
}

#[async_trait]
pub trait ProbeSource: Send + Sync {
    async fn probe(&self) -> Result<Probe, LogError>;
}

#[async_trait]
impl ProbeSource for LogClient {
    async fn probe(&self) -> Result<Probe, LogError> {
        LogClient::probe(self).await
    }
}

/// For a node running without the log: returns once its enclave is in log mode (the caller then stops
/// the process). Unreadable reads are retried — the startup check already established the mode once.
pub async fn watch_for_log_mode(c: &dyn ProbeSource, every: Duration) {
    loop {
        if let Ok(Probe::Head(h)) = c.probe().await {
            if h.on {
                return;
            }
        }
        tokio::time::sleep(every).await;
    }
}

// ── Adapters ────────────────────────────────────────────────────────────

/// The enclave, as the follower sees it: the log client plus this node's signer credentials.
pub struct EnclaveAdapter {
    pub client: LogClient,
    pub account_id: String,
    pub session_key: [u8; 32],
}

#[async_trait]
impl Enclave for EnclaveAdapter {
    async fn head(&self) -> Result<Head, LogError> {
        self.client.head().await
    }
    async fn view(&self) -> Result<crate::log_client::View, LogError> {
        self.client.view().await
    }
    async fn apply(&self, input: &ApplyInput<'_>) -> Result<crate::log_client::Applied, LogError> {
        self.client
            .apply(input, &self.account_id, &self.session_key)
            .await
    }
    async fn builder_open(&self) -> Result<bool, LogError> {
        Ok(self.client.read_head().await?.builder_open)
    }
    async fn check_applied(
        &self,
        seq: u64,
        term: u64,
        chain_hash: &[u8; 32],
        view: &[u8; 32],
        bundle: &[u8],
        quorum: bool,
    ) -> Result<(), LogError> {
        self.client
            .check_applied(seq, term, chain_hash, view, bundle, quorum)
            .await
    }
    async fn abandon(&self, batch: &[u8], nacks: &[u8]) -> Result<(), LogError> {
        self.client
            .abandon(batch, nacks, &self.account_id, &self.session_key)
            .await
    }
    async fn cosign(&self, batch: &[u8], auth: &[u8], share: &[u8]) -> Result<Vec<u8>, LogError> {
        self.client
            .cosign(batch, auth, share, &self.account_id, &self.session_key)
            .await
    }
    async fn note_certified(&self, bundle: &[u8]) -> Result<(), LogError> {
        self.client
            .note_certified(bundle, &self.account_id, &self.session_key)
            .await
    }
}

#[async_trait]
impl crate::log_producer::ProducerEnclave for EnclaveAdapter {
    async fn book(&self) -> Result<crate::log_producer::Mirror> {
        let b = self.client.book_all().await?;
        Ok(crate::log_producer::Mirror {
            orders: b.orders,
            last_order_id: b.last_order_id,
        })
    }
    async fn begin(&self, quote_blob: &[u8], market_id: u32, term: u64) -> Result<(), LogError> {
        self.client.begin(quote_blob, market_id, term).await
    }
    async fn add(&self, entry: &[u8], blob: &[u8]) -> Result<(), LogError> {
        self.client.add(entry, blob).await
    }
    async fn commit(&self) -> Result<crate::log_client::Committed, LogError> {
        self.client
            .commit(&self.account_id, &self.session_key)
            .await
    }
    async fn head(&self) -> Result<Head, LogError> {
        self.client.head().await
    }
    async fn position_size(&self, user: &str, position_id: u32) -> Result<Option<i64>> {
        Ok(self.client.position_size(user, position_id).await?)
    }
    async fn attested_close_time(&self) -> Result<u64> {
        Ok(self.client.attested_clock().await?.1)
    }
    async fn fill_band_bp(&self) -> Result<i64> {
        Ok(self.client.fill_band_bp().await?)
    }
}

#[async_trait]
impl crate::log_rejoin::RejoinEnclave for EnclaveAdapter {
    async fn rejoin_challenge(&self) -> Result<[u8; 32], LogError> {
        self.client.rejoin_challenge().await
    }
    async fn rejoin(&self, reports: &[u8]) -> Result<(), LogError> {
        self.client
            .rejoin(reports, &self.account_id, &self.session_key)
            .await
    }
}

/// What the head-report server asks of this node's enclave.
#[async_trait]
pub trait HeadReportEnclave: Send + Sync {
    /// This node's enclave-signed head report over a member's challenge.
    async fn head_report(&self, challenge: &[u8; 32]) -> Result<Vec<u8>, LogError>;
    /// #282 (W): this node's APPLIED share over its own head batch, against another member's share.
    async fn cosign(&self, batch: &[u8], auth: &[u8], share: &[u8]) -> Result<Vec<u8>, LogError>;
}

#[async_trait]
impl HeadReportEnclave for EnclaveAdapter {
    async fn head_report(&self, challenge: &[u8; 32]) -> Result<Vec<u8>, LogError> {
        self.client
            .head_report(challenge, &self.account_id, &self.session_key)
            .await
    }
    async fn cosign(&self, batch: &[u8], auth: &[u8], share: &[u8]) -> Result<Vec<u8>, LogError> {
        Enclave::cosign(self, batch, auth, share).await
    }
}

/// D11.3: answer member peers' head-report requests with this node's enclave-signed report over THEIR
/// challenge. A refusal (fenced, unsealed, off, amnesic peers asking) is answered with "no report".
///
/// R1: a report over a stale head this node did not sign says MAY_SIGN 0, and the enclave seals that as
/// a promise never to cosign the head. So every batch in `cosigns` (this node's own batches with another
/// member's share in hand) is cosigned FIRST, in this same handling: the enclave seals SIGNED for it and
/// the report then says MAY_SIGN 1. The share the enclave returns is not published here; the follower's
/// own cosign round asks again (a cosign of a SIGNED head is answered again) and publishes it.
pub async fn serve_head_reports<E: HeadReportEnclave>(
    enclave: E,
    mut asks: mpsc::Receiver<crate::log_transport::HeadReportAsk>,
    cosigns: crate::log_follower::CosignBook,
) {
    while let Some(a) = asks.recv().await {
        let r = head_report_after_cosigns(&enclave, &cosigns, &a.challenge).await;
        let _ = a.reply.send(r);
    }
}

/// R1: one head-report request: the pending cosigns first, then the report.
pub async fn head_report_after_cosigns<E: HeadReportEnclave + ?Sized>(
    enclave: &E,
    cosigns: &crate::log_follower::CosignBook,
    challenge: &[u8; 32],
) -> Option<Vec<u8>> {
    for p in cosigns.pending() {
        match enclave.cosign(&p.batch, &p.auth, &p.share).await {
            Ok(_) => tracing::info!(
                seq = p.seq,
                "log: cosigned this node's own batch before a head report (R1)"
            ),
            Err(e) => tracing::info!(
                seq = p.seq,
                "log: cosign before a head report not done: {e}"
            ),
        }
    }
    match enclave.head_report(challenge).await {
        Ok(r) => {
            // the enclave sealed a promise never to sign its head: the follower's step-down reads it
            if let Some(h) = crate::log_transport::head_report_promise(&r) {
                cosigns.note_promise(h);
            }
            Some(r)
        }
        Err(e) => {
            tracing::warn!("head report refused by this node's enclave: {e}");
            None
        }
    }
}

/// The batch a NACK names: its seq (bytes 0..8, big-endian) and chain hash (8..40), as the member
/// that asked checks them.
fn nack_names(n: &[u8]) -> Option<(u64, [u8; 32])> {
    if n.len() != crate::log_client::NACK_LEN {
        return None;
    }
    let seq = u64::from_be_bytes(n.get(..8)?.try_into().ok()?);
    let chain: [u8; 32] = n.get(8..40)?.try_into().ok()?;
    Some((seq, chain))
}

/// Answer member peers' NACK requests from this node's enclave: the enclave decides from its own head
/// and clock; its refusal code goes back to the asker (an unreachable enclave is "no answer").
pub async fn serve_nacks(
    enclave: EnclaveAdapter,
    mut asks: mpsc::Receiver<crate::log_transport::NackAsk>,
    witnesses: crate::log_follower::WitnessBook,
) {
    use crate::log_client::LogOutcome;
    use crate::log_transport::NackResponse;
    while let Some(a) = asks.recv().await {
        // #282 (b): this node holds another member's share over that batch and applies it on that
        // share; a NACK signed first would leave the batch neither certifiable nor retirable
        if witnesses.declines_nack(&a.req.batch) {
            tracing::info!(
                seq = crate::log_store::batch_seq(&a.req.batch),
                "log: NACK declined: this node holds another member's share over that batch"
            );
            let _ = a.reply.send(NackResponse::None);
            continue;
        }
        let r = match enclave
            .client
            .nack(
                &a.req.batch,
                &a.req.sig_bundle,
                &enclave.account_id,
                &enclave.session_key,
            )
            .await
        {
            Ok(n) => {
                tracing::info!(
                    seq = crate::log_store::batch_seq(&a.req.batch),
                    "log: this node's enclave signed a NACK for a member's uncertified batch"
                );
                // #189: the batch it names (seq, chain hash), for the view compare
                if let Some((seq, chain)) = nack_names(&n) {
                    witnesses.note_nacked(seq, chain);
                }
                NackResponse::Nack(n)
            }
            Err(LogError::Enclave(o)) => match o {
                LogOutcome::Halted(c) | LogOutcome::Refused(c) | LogOutcome::Transient(c) => {
                    NackResponse::Refused(c)
                }
                LogOutcome::Off => NackResponse::Refused(crate::log_client::rc::OFF),
                LogOutcome::Ok | LogOutcome::AlreadyApplied | LogOutcome::NotRun => {
                    NackResponse::None
                }
            },
            Err(e) => {
                tracing::warn!("NACK request: this node's enclave did not answer: {e}");
                NackResponse::None
            }
        };
        let _ = a.reply.send(r);
    }
}

/// The network, as the follower sees it: the p2p node's log channel.
pub struct NetAdapter {
    pub tx: mpsc::Sender<LogOutbound>,
    pub fetch_timeout: Duration,
}

#[async_trait]
impl Net for NetAdapter {
    async fn fetch(
        &self,
        kind: FetchKind,
        seq: u64,
        peer: PeerId,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(LogOutbound::Fetch {
                kind,
                seq,
                peer,
                reply,
            })
            .await
            .map_err(|_| anyhow::anyhow!("p2p log channel closed"))?;
        match tokio::time::timeout(self.fetch_timeout, rx).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => bail!("fetch dropped"),
            Err(_) => bail!("fetch timed out"),
        }
    }
    async fn publish(&self, out: Outgoing) {
        if self.tx.send(LogOutbound::Publish(out)).await.is_err() {
            tracing::warn!("p2p log channel closed; publish dropped");
        }
    }
    async fn nack(
        &self,
        peer: PeerId,
        req: crate::log_transport::NackRequest,
    ) -> anyhow::Result<crate::log_transport::NackResponse> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(LogOutbound::Nack { req, peer, reply })
            .await
            .map_err(|_| anyhow::anyhow!("p2p log channel closed"))?;
        match tokio::time::timeout(self.fetch_timeout, rx).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => bail!("NACK request dropped"),
            Err(_) => bail!("NACK request timed out"),
        }
    }
}

#[async_trait]
impl crate::log_rejoin::RejoinNet for NetAdapter {
    async fn head_report(
        &self,
        peer: PeerId,
        challenge: [u8; 32],
    ) -> anyhow::Result<Option<Vec<u8>>> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(LogOutbound::HeadReport {
                challenge,
                peer,
                reply,
            })
            .await
            .map_err(|_| anyhow::anyhow!("p2p log channel closed"))?;
        match tokio::time::timeout(self.fetch_timeout, rx).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => bail!("head report dropped"),
            Err(_) => bail!("head report timed out"),
        }
    }
}

// ── O-c: the state transfer, through this node's enclave and the p2p node ──

#[async_trait]
impl crate::log_xfer::XferEnclave for EnclaveAdapter {
    async fn head(&self) -> Result<Head, LogError> {
        self.client.head().await
    }
    async fn xfer_challenge(&self) -> Result<[u8; 32], LogError> {
        self.client.xfer_challenge().await
    }
    async fn target_info(&self) -> Result<Vec<u8>, LogError> {
        self.client.target_info().await
    }
    async fn xfer_export(
        &self,
        eph_pub: &[u8],
        binding: &[u8],
        evidence: &crate::log_client::XferEvidence,
        cert_bundle: &[u8],
    ) -> Result<crate::log_client::XferExported, LogError> {
        self.client
            .xfer_export(
                eph_pub,
                binding,
                evidence,
                cert_bundle,
                &self.account_id,
                &self.session_key,
            )
            .await
    }
    async fn xfer_chunk(
        &self,
        transfer_id: &[u8; 32],
        index: u32,
    ) -> Result<(Vec<u8>, [u8; 16]), LogError> {
        self.client.xfer_chunk(transfer_id, index).await
    }
    async fn xfer_open(
        &self,
        challenge: &[u8; 32],
        target_info: Option<&[u8]>,
    ) -> Result<crate::log_client::XferOpened, LogError> {
        self.client
            .xfer_open(challenge, target_info, &self.account_id, &self.session_key)
            .await
    }
    async fn xfer_put(
        &self,
        header: &[u8],
        header_bundle: &[u8],
        index: u32,
        ct: &[u8],
        tag: &[u8; 16],
    ) -> Result<(), LogError> {
        self.client
            .xfer_put(header, header_bundle, index, ct, tag)
            .await
    }
    async fn xfer_install(&self, cert_bundle: &[u8]) -> Result<(), LogError> {
        self.client.xfer_install(cert_bundle).await
    }
}

#[async_trait]
impl crate::log_xfer::XferNet for NetAdapter {
    async fn xfer(
        &self,
        peer: PeerId,
        req: crate::log_xfer::XferReq,
    ) -> anyhow::Result<crate::log_xfer::XferResponse> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(LogOutbound::Xfer { req, peer, reply })
            .await
            .map_err(|_| anyhow::anyhow!("p2p log channel closed"))?;
        // a transfer request may run QvE or carry a 1 MiB chunk: the transport's own timeout bounds it
        match tokio::time::timeout(Duration::from_secs(90), rx).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => bail!("state transfer request dropped"),
            Err(_) => bail!("state transfer request timed out"),
        }
    }
}

/// O-c: what the loop needs to repair a repairable halt by a state transfer.
pub struct XferParts<'a> {
    pub enclave: &'a dyn crate::log_xfer::XferEnclave,
    pub net: &'a dyn crate::log_xfer::XferNet,
    /// The members share this machine (the SIM cluster): LA evidence instead of a DCAP quote.
    pub same_platform: bool,
    /// After a failed transfer, wait this long before the next (a "not ahead" answer waits `retry`).
    pub backoff: Duration,
    pub retry: Duration,
}

// ── Health ─────────────────────────────────────────────────────────────

/// Alarms kept for the status endpoint.
const RECENT_ALARMS: usize = 32;

#[derive(Debug, Clone, Default, Serialize)]
pub struct LogStatus {
    /// "legacy" | "follow"
    pub mode: &'static str,
    /// The enclave reports log mode.
    pub on: bool,
    pub enclave_seq: u64,
    pub stored_seq: Option<u64>,
    /// 10d-1d F1: every stored batch up to here has a 2-of-3 certificate on this node: it is final.
    /// Batches above it are stored, not final.
    pub final_seq: Option<u64>,
    /// 10d-1d O-a: the producer holds its next batch until this stored batch is certified.
    pub producer_waits_cert: Option<u64>,
    /// 10d-1d O-b: this node's batch at this seq was replaced by the cluster's certified one (it is not
    /// in the cluster's history); the node is halted.
    pub orphaned_seq: Option<u64>,
    /// The term of the orphaned batch.
    pub orphaned_term: Option<u64>,
    /// This node stopped following (code of the refusal).
    pub halted: Option<i64>,
    /// This node's replicated state differs from the log it was given: its reads are not the cluster's.
    pub diverged: bool,
    pub last_step: String,
    /// The leader must hold its next commit: member views disagree with no majority (C1).
    pub view_hold: bool,
    /// 10d-1d R3: the highest seq the cluster is known to have (a member's announcement or this
    /// node's store); reads lag it by at most K.
    pub max_seen_seq: Option<u64>,
    /// The last seq every member reported the same view for.
    pub view_agreed_seq: Option<u64>,
    /// This node's XRPL sync gate.
    pub sync: SyncStatus,
    /// 10d-1b: the log leader election (absent before genesis or without it).
    pub election: Option<crate::log_election::Status>,
    /// 10d-1c: messages the transport dropped because a consumer's queue was full (it never waits on
    /// one). A count that keeps rising means that consumer is persistently too slow.
    pub queue_drops: QueueDrops,
    pub alarms_total: u64,
    pub recent_alarms: Vec<String>,
    /// Upgrade tooling: this node's producer is quiesced (it begins no batch; see crate::log_quiesce).
    pub quiesced: bool,
    /// How long it has been quiesced.
    pub quiesced_for_ms: Option<u64>,
    /// E8/E9 set-change proposals this node holds (gossiped copies included).
    pub proposals_held: usize,
    /// Upgrade tooling: the last consistent read of this node's enclave head and view, for the
    /// consistent-cut preflight (`log-cut-preflight`).
    pub cut: Option<CutRead>,
    /// The enclave's MRENCLAVE allowlist head (in log mode: the log's replicated allowlist).
    pub allowlist: Option<AllowlistRead>,
    /// Upgrade tooling: the last complete log withdrawal sweep (None before the first one). The cut
    /// preflight refuses while any reserved withdrawal's Payment has landed on the ledger but is not
    /// settled yet, unless the NEW side can settle it from on-chain data after the cut (see
    /// crate::log_cut): `crossable` / `blocked` split those rows, with the reason for each blocked one.
    pub withdrawals: Option<WithdrawalSweepRead>,
    /// Upgrade tooling: the last read of the enclave staged in this node's free slot (the NEW of an
    /// upgrade) and of this node's own, for the crossing rule above. None without a free slot known.
    pub staged: Option<crate::log_cut::StagedJson>,
    /// D11.3, as this orchestrator knows it: true until a rejoin probe of its own enclave answered
    /// "not amnesic" (`rejoin` with no reports succeeded; a rejoin round's or a follow round's), and
    /// true again whenever a later probe did not (the enclave restarted under this host, a round is
    /// still catching up, or failed). It
    /// starts true: nothing is known before the first probe. The upgrade preflight requires false.
    pub amnesic: bool,
    /// How old that knowledge is when the status is served (u64::MAX before the first probe). The
    /// probe repeats every few seconds while quiesced.
    pub amnesic_age_ms: u64,
    /// Retiring an uncertified head batch of this node's own (NACK / ABANDON): its state, the NACKs
    /// collected, the last refusal code and the last batch retired.
    pub abandon: crate::log_follower::AbandonStatus,
    /// #282: this node's own share over a batch it built, signed by a cosign against another member's
    /// share: its state, the calls, and the own batches left uncosigned because they went stale first.
    pub cosign: crate::log_follower::CosignStatus,
    /// #199: the anchor of the log's trust section, the record deposit and withdrawal-settle proofs are
    /// checked against in log mode (E2 re-anchors it). Present in log mode only; filled in for the status
    /// by [`LogStatus::classify_trust_anchor`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_anchor: Option<TrustAnchor>,
    #[serde(skip)]
    amnesic_at: Option<Instant>,
}

/// #199: the log trust section's anchor (`GET /v1/perp/log/trust`), judged against the attested ledger
/// with the same window and classification as the legacy record's (`attested_clock::anchor_gap`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct TrustAnchor {
    pub pinned_ledger_seq: u64,
    pub unl_epoch: u64,
    pub quorum_num: u32,
    pub quorum_den: u32,
    pub gap_ledgers: u64,
    pub window_ledgers: u64,
    /// "unknown" | "fresh" | "due" | "expired" | "chain_reset"; "expired" means deposit and
    /// withdrawal-settle proofs above the window are refused until E2 re-anchors the section.
    pub state: &'static str,
    /// how old the read of the section is when the status is served (u64::MAX before the first read)
    pub age_ms: u64,
    #[serde(skip)]
    at: Option<Instant>,
}

/// One read of the enclave's head and view at the same seq.
#[derive(Debug, Clone, Default, Serialize)]
pub struct CutRead {
    pub seq: u64,
    pub chain_hash: String,
    pub view_digest: String,
    pub builder_open: bool,
    pub fenced: bool,
    /// the producer was quiesced when this was read
    pub read_while_quiesced: bool,
    /// how old the read is when the status is served
    pub age_ms: u64,
    #[serde(skip)]
    at: Option<Instant>,
}

/// The allowlist head as the enclave reports it.
#[derive(Debug, Clone, Default, Serialize)]
pub struct AllowlistRead {
    pub epoch: u64,
    pub digest: String,
    pub age_ms: u64,
    #[serde(skip)]
    at: Option<Instant>,
}

/// One complete log withdrawal sweep, as the cut preflight reads it.
#[derive(Debug, Clone, Default, Serialize)]
pub struct WithdrawalSweepRead {
    /// Every reserved withdrawal the enclave listed in this pass (any verdict).
    pub rows: u64,
    /// Of those, rows whose escrow Sequence slot is consumed: the Payment landed (tesSUCCESS or a tec
    /// result) and the row waits for its settle (E6) to be carried.
    pub landed_unsettled: u64,
    /// Rows whose Payment can no longer land while the slot below them is unconsumed (an operator case).
    pub stranded: u64,
    pub age_ms: u64,
    /// Of the landed rows: those the staged NEW can settle after the cut from on-chain data (filled in
    /// when the status is served, from the sweep's proofs and the latest staged read).
    pub crossable: Vec<crate::log_cut::CrossRow>,
    /// The landed and stranded rows that may not cross the cut, each with why.
    pub blocked: Vec<crate::log_cut::BlockedRow>,
    /// `crossable`'s length.
    pub crossable_historical: u64,
    /// The sweep's historically provable rows and the rows it could not prove.
    #[serde(skip)]
    provable: Vec<crate::log_cut::CrossRow>,
    #[serde(skip)]
    not_provable: Vec<crate::log_cut::BlockedRow>,
    /// This orchestrator's --log-wd-kind5 (kind 6 rides it).
    #[serde(skip)]
    kind6_flag: bool,
    #[serde(skip)]
    at: Option<Instant>,
}

/// One sweep's crossing evidence, for [`LogHealth::record_withdrawal_sweep`].
#[derive(Debug, Clone, Default)]
pub struct SweepCrossing {
    pub provable: Vec<crate::log_cut::CrossRow>,
    pub not_provable: Vec<crate::log_cut::BlockedRow>,
    pub kind6_flag: bool,
}

fn age_ms(at: Option<Instant>) -> u64 {
    at.map_or(u64::MAX, |t| {
        u64::try_from(t.elapsed().as_millis()).unwrap_or(u64::MAX)
    })
}

/// Per-queue drop counts (see [`LogStatus::queue_drops`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct QueueDrops {
    pub log: u64,
    pub election: u64,
}

/// Which consumer's queue a dropped message was meant for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropQueue {
    Log,
    Election,
}

impl LogStatus {
    fn state_is_not_the_clusters(&self) -> bool {
        self.diverged || self.halted.is_some()
    }

    /// #199: in log mode, judge the trust section's anchor against the attested ledger (the same
    /// window and states as the legacy record). Before the first read it is reported as "unknown".
    /// Outside log mode nothing is added.
    pub fn classify_trust_anchor(&mut self, attested_ledger_seq: u64, chain_reset: bool) {
        use crate::attested_clock::{anchor_gap, AnchorGap, UNL_PIN_WINDOW_LEDGERS};
        if self.mode != "follow" {
            return;
        }
        let t = self.trust_anchor.get_or_insert_with(|| TrustAnchor {
            age_ms: u64::MAX,
            ..TrustAnchor::default()
        });
        let (st, gap) = match anchor_gap(attested_ledger_seq, t.pinned_ledger_seq) {
            AnchorGap::Unknown => ("unknown", 0),
            AnchorGap::Fresh(g) => ("fresh", g),
            AnchorGap::DueSoon(g) => ("due", g),
            AnchorGap::Expired(g) => ("expired", g),
        };
        t.gap_ledgers = gap;
        t.window_ledgers = UNL_PIN_WINDOW_LEDGERS;
        t.state = if chain_reset { "chain_reset" } else { st };
    }
}

#[derive(Debug, Default)]
pub struct LogHealth(
    Mutex<LogStatus>,
    /// 10d-1d F3: where the log's public events go (the WS `log` channel), once wired.
    std::sync::OnceLock<tokio::sync::broadcast::Sender<crate::ws::WsEvent>>,
);

impl LogHealth {
    pub fn new(mode: &'static str) -> Self {
        Self(
            Mutex::new(LogStatus {
                mode,
                amnesic: true,
                amnesic_age_ms: u64::MAX,
                ..LogStatus::default()
            }),
            std::sync::OnceLock::new(),
        )
    }

    /// 10d-1d F3: send `final` and `orphaned` events here (the WS broadcast).
    pub fn publish_events_to(&self, tx: tokio::sync::broadcast::Sender<crate::ws::WsEvent>) {
        let _ = self.1.set(tx);
    }

    /// Whether this node runs the replicated log (no per-user WS channel then).
    pub fn log_mode(&self) -> bool {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).mode == "follow"
    }

    pub fn snapshot(&self) -> LogStatus {
        let mut s = self.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(c) = s.cut.as_mut() {
            c.age_ms = age_ms(c.at);
        }
        if let Some(a) = s.allowlist.as_mut() {
            a.age_ms = age_ms(a.at);
        }
        if let Some(st) = s.staged.as_mut() {
            st.age_ms = age_ms(st.at);
        }
        if let Some(w) = s.withdrawals.as_mut() {
            w.age_ms = age_ms(w.at);
            let (c, b) = crate::log_cut::member_split(
                &w.provable,
                &w.not_provable,
                s.staged.as_ref(),
                w.kind6_flag,
            );
            w.crossable_historical = u64::try_from(c.len()).unwrap_or(u64::MAX);
            w.crossable = c;
            w.blocked = b;
        }
        s.amnesic_age_ms = age_ms(s.amnesic_at);
        if let Some(t) = s.trust_anchor.as_mut() {
            t.age_ms = age_ms(t.at);
        }
        s
    }

    /// #199: record a read of the log's trust section.
    pub fn record_trust(&self, sec: &crate::unl_e2::Section) {
        self.update(|s| {
            s.trust_anchor = Some(TrustAnchor {
                pinned_ledger_seq: sec.pinned_ledger_seq,
                unl_epoch: sec.unl_epoch,
                quorum_num: sec.quorum_num,
                quorum_den: sec.quorum_den,
                state: "unknown",
                at: Some(Instant::now()),
                ..TrustAnchor::default()
            })
        });
    }

    /// A rejoin probe's answer about this node's amnesia (see [`LogStatus::amnesic`]).
    fn record_amnesia(&self, r: &crate::log_rejoin::Round) {
        self.record_amnesic(!amnesia_ended(r));
    }

    /// What this node's latest probe of its enclave showed about amnesia (a rejoin round, or the
    /// follow round's local probe).
    fn record_amnesic(&self, amnesic: bool) {
        self.update(|s| {
            s.amnesic = amnesic;
            s.amnesic_at = Some(Instant::now());
        });
    }

    /// Whether this node must refuse trading reads and writes: its replicated state is known not to be
    /// the cluster's. That is any halt — the follower latches a halt only for a code it can no longer follow
    /// past (diverged, fenced, a prologue failure, a refusal while fenced), after which the state stays
    /// frozen and falls further behind. A transient refusal (gap, stale, not yet) never latches a halt: the
    /// follower keeps fetching and catches up. Any halt, not a list of codes, so a new halt code cannot
    /// leave this open.
    pub fn refuses_trading(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .state_is_not_the_clusters()
    }

    pub fn set_mode(&self, mode: &'static str) {
        self.update(|s| s.mode = mode);
    }

    /// Count one message the transport dropped for a full queue; the new total for that queue.
    pub fn count_drop(&self, q: DropQueue) -> u64 {
        let mut n = 0;
        self.update(|s| {
            let c = match q {
                DropQueue::Log => &mut s.queue_drops.log,
                DropQueue::Election => &mut s.queue_drops.election,
            };
            *c = c.saturating_add(1);
            n = *c;
        });
        n
    }

    /// Record a complete log withdrawal sweep (for the cut preflight).
    pub fn record_withdrawal_sweep(
        &self,
        rows: u64,
        landed_unsettled: u64,
        stranded: u64,
        crossing: SweepCrossing,
    ) {
        self.update(|s| {
            s.withdrawals = Some(WithdrawalSweepRead {
                rows,
                landed_unsettled,
                stranded,
                age_ms: 0,
                provable: crossing.provable,
                not_provable: crossing.not_provable,
                kind6_flag: crossing.kind6_flag,
                at: Some(Instant::now()),
                ..Default::default()
            })
        });
    }

    /// Record a read of the staged enclave at `base` (its MRENCLAVE and kind-6 capability) and of this
    /// node's own MRENCLAVE; `Err` when either read failed.
    pub fn record_staged(
        &self,
        base: &str,
        read: std::result::Result<([u8; 32], [u8; 32], bool), String>,
    ) {
        let st = match read {
            Ok((new, own, k6)) => crate::log_cut::StagedJson {
                base: base.to_string(),
                mrenclave: Some(hex::encode(new)),
                own_mrenclave: Some(hex::encode(own)),
                wd_settle_kind6: k6,
                error: None,
                age_ms: 0,
                at: Some(Instant::now()),
            },
            Err(e) => crate::log_cut::StagedJson {
                base: base.to_string(),
                error: Some(e),
                at: Some(Instant::now()),
                ..Default::default()
            },
        };
        self.update(|s| s.staged = Some(st));
    }

    /// This node's producer is quiesced (the sweep checks the crossing rule only then).
    pub fn is_quiesced(&self) -> bool {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).quiesced
    }

    pub(crate) fn update(&self, f: impl FnOnce(&mut LogStatus)) {
        f(&mut self.0.lock().unwrap_or_else(|e| e.into_inner()));
    }

    /// Record the follower's state, the step just taken (if any), the head, and drain its alarms.
    fn record(&self, f: &mut Follower, step: Option<&Step>, head: Option<&Head>, hold: bool) {
        let alarms = f.take_alarms();
        let mut events = Vec::new();
        self.update(|s| {
            // F3: one `final` per advance, carrying the new top; `orphaned` once
            let fin = f.final_seq();
            if fin.is_some() && fin > s.final_seq {
                events.extend(fin.map(|seq| crate::ws::WsEvent::LogFinal { seq }));
            }
            if let (None, Some((seq, term))) = (s.orphaned_seq, f.orphaned()) {
                events.push(crate::ws::WsEvent::LogOrphaned { seq, term });
            }
            if let Some(h) = head {
                s.on = h.on;
                s.enclave_seq = h.seq;
            }
            s.stored_seq = f.store().last_seq();
            s.final_seq = f.final_seq();
            s.max_seen_seq = f.max_seen_seq();
            s.orphaned_seq = f.orphaned().map(|(q, _)| q);
            s.orphaned_term = f.orphaned().map(|(_, t)| t);
            s.halted = f.halted();
            s.diverged = matches!(f.halted(), Some(c) if c == crate::log_client::rc::DIVERGED);
            if let Some(step) = step {
                s.last_step = format!("{step:?}");
            }
            s.view_hold = hold;
            s.abandon = f.abandon_status();
            s.cosign = f.cosign_status();
            for a in alarms {
                s.alarms_total = s.alarms_total.saturating_add(1);
                if s.recent_alarms.len() == RECENT_ALARMS {
                    s.recent_alarms.remove(0);
                }
                s.recent_alarms.push(format!("{a:?}"));
            }
        });
        if let Some(tx) = self.1.get() {
            for e in events {
                let _ = tx.send(e);
            }
        }
    }
}

// ── The loop ───────────────────────────────────────────────────────────

/// This node's own XRPL endpoint, for the sync gate.
#[async_trait]
pub trait XrplSource: Send + Sync {
    async fn server_info(&self) -> Result<ServerInfo>;
}

pub struct XrplHttp {
    pub http: reqwest::Client,
    pub url: String,
}

#[async_trait]
impl XrplSource for XrplHttp {
    async fn server_info(&self) -> Result<ServerInfo> {
        crate::log_sync::server_info(&self.http, &self.url).await
    }
}

/// What the loop runs against.
pub struct LoopParts<'a> {
    pub enclave: &'a dyn Enclave,
    pub net: &'a dyn Net,
    pub xrpl: &'a dyn XrplSource,
    pub health: &'a LogHealth,
    /// This node's peer id (its own view reports are filed under it).
    pub me: PeerId,
    pub tick: Duration,
    /// S1: the rejoin after every start (the same enclave and network, seen through their rejoin
    /// calls) and the members asked for head reports (every member but this node).
    pub rejoin_enclave: &'a dyn crate::log_rejoin::RejoinEnclave,
    pub rejoin_net: &'a dyn crate::log_rejoin::RejoinNet,
    pub peers: Vec<PeerId>,
    /// 10d-1b/c: the log loop's end of the election task (which runs on its own).
    pub election: Option<ElectionLink>,
    /// 10d-1c: the producer (needs the election): it builds batches while this node is the leader.
    pub producer: Option<ProducerParts<'a>>,
    /// O-c: repair a repairable halt by taking the certified state from a member (off without it).
    pub xfer: Option<XferParts<'a>>,
    /// #225 G5: set-change proposals from this node's admin route (off without it).
    pub proposals: Option<tokio::sync::mpsc::Receiver<crate::log_propose::Local>>,
    /// F2: the operator's local drop of held proposals (same admin listener; off without it).
    pub proposal_drops: Option<tokio::sync::mpsc::Receiver<crate::log_propose::DropReq>>,
    /// Upgrade tooling: the operator's quiesce flag for this node's producer (crate::log_quiesce).
    pub quiesce: std::sync::Arc<crate::log_quiesce::Quiesce>,
    /// Upgrade tooling: where the enclave's allowlist head is read for the status (off without it).
    pub allowlist: Option<&'a dyn crate::mrenclave_governance::AllowlistStatusSource>,
    /// #199: where the log trust section is read for the status (off without it).
    pub trust: Option<&'a dyn LogTrustSource>,
}

/// How often the consistent-cut read (head + view + allowlist) is refreshed for the status: often while
/// quiesced (the upgrade preflight reads it), rarely otherwise (the view digest is computed over the
/// whole state).
pub const CUT_READ_QUIESCED: Duration = Duration::from_secs(3);
pub const CUT_READ_IDLE: Duration = Duration::from_secs(30);

/// #199: refresh the trust section's anchor for the status. A failed read keeps the last one (its
/// `age_ms` keeps growing).
async fn read_trust(trust: &dyn LogTrustSource, health: &LogHealth) {
    match trust.section().await {
        Ok(sec) => health.record_trust(&sec),
        Err(e) => tracing::debug!("log status: trust section unreadable: {e:#}"),
    }
}

/// One consistent-cut read: head, builder flag, view, then the head again. Recorded only if the two head
/// reads and the view agree on (seq, chain_hash), so the record never mixes two seqs.
async fn read_cut(
    enclave: &dyn Enclave,
    allowlist: Option<&dyn crate::mrenclave_governance::AllowlistStatusSource>,
    quiesced: bool,
    health: &LogHealth,
) {
    if let Some(a) = allowlist {
        match a.current().await {
            Ok((epoch, digest)) => health.update(|s| {
                s.allowlist = Some(AllowlistRead {
                    epoch,
                    digest: hex::encode(digest),
                    age_ms: 0,
                    at: Some(Instant::now()),
                })
            }),
            Err(e) => tracing::debug!("log status: allowlist head unreadable: {e:#}"),
        }
    }
    let (Ok(h1), Ok(open), Ok(v), Ok(h2)) = (
        enclave.head().await,
        enclave.builder_open().await,
        enclave.view().await,
        enclave.head().await,
    ) else {
        return;
    };
    if !cut_reads_agree(&h1, &v, &h2) {
        return;
    }
    health.update(|s| {
        s.on = h2.on;
        s.enclave_seq = h2.seq;
        s.cut = Some(CutRead {
            seq: v.seq,
            chain_hash: hex::encode(v.chain_hash),
            view_digest: hex::encode(v.digest),
            builder_open: open,
            fenced: h2.fenced,
            read_while_quiesced: quiesced,
            age_ms: 0,
            at: Some(Instant::now()),
        });
    });
}

/// The two head reads around the view name the same batch the view was taken at.
fn cut_reads_agree(h1: &Head, v: &crate::log_client::View, h2: &Head) -> bool {
    h1.seq == v.seq
        && h2.seq == v.seq
        && h1.chain_hash == v.chain_hash
        && h2.chain_hash == v.chain_hash
}

/// The quote blob a batch is begun with, and the pin it fixes.
#[async_trait]
pub trait QuoteSource: Send + Sync {
    /// A blob of signed quotes published at `publish_time` (ripple-epoch seconds) and its pin (FP8): the
    /// median the enclave derives from it (the sorted quote at index (n-1)/2).
    async fn quote(&self, publish_time: u64) -> Result<(Vec<u8>, i64)>;
}

/// The quote source on testnet: this node's price feed, signed with every key of the
/// `PRICE_PUBLISHER_KEYS` test file (the same mechanism-proof signer as the signed price push). Every
/// quote carries the SAME price, so the median the enclave derives — whichever valid subset it counts —
/// is exactly that price: that is the pin. Independent publishers replace this signer when they exist
/// (then the pin is the median of their quotes, sorted index (n-1)/2).
pub struct SignedTestQuotes {
    pub keys_path: Option<String>,
    pub http: reqwest::Client,
    pub network_id: u32,
    pub market_id: u32,
    /// the last fetched price (FP8) and when; re-fetched when older than `max_age`
    pub cache: std::sync::Mutex<Option<(i64, Instant)>>,
    pub max_age: Duration,
}

#[async_trait]
impl QuoteSource for SignedTestQuotes {
    async fn quote(&self, publish_time: u64) -> Result<(Vec<u8>, i64)> {
        let keys = self
            .keys_path
            .as_deref()
            .filter(|k| !k.is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "PRICE_PUBLISHER_KEYS is unset: no quote can be signed (no key is hardcoded)"
                )
            })?;
        let cached = *self.cache.lock().unwrap_or_else(|e| e.into_inner());
        let price = match cached {
            Some((p, at)) if at.elapsed() < self.max_age => p,
            _ => {
                let f = crate::price_feed::fetch_xrp_price(&self.http).await?;
                let p = crate::types::FP8::from_f64(f).raw();
                anyhow::ensure!(p > 0, "the price feed gave a non-positive price");
                *self.cache.lock().unwrap_or_else(|e| e.into_inner()) = Some((p, Instant::now()));
                p
            }
        };
        let blob = crate::price_publisher::test_sign_local_quotes(
            keys,
            self.network_id,
            self.market_id,
            price,
            publish_time,
        )?;
        Ok((blob, price))
    }
}

/// E1's source: the published validator list's manifests (binary STObjects).
#[async_trait]
pub trait ManifestSource: Send + Sync {
    async fn manifests(&self) -> Result<Vec<Vec<u8>>>;
}

/// The published validator list over HTTP (the same list the per-node UNL refresh reads).
pub struct VlManifests {
    pub http: reqwest::Client,
    pub url: String,
}

#[async_trait]
impl ManifestSource for VlManifests {
    async fn manifests(&self) -> Result<Vec<Vec<u8>>> {
        let vl: serde_json::Value = self.http.get(&self.url).send().await?.json().await?;
        crate::unl_refresh::manifests_from_vl(&vl)?
            .into_iter()
            .map(|(_, h)| hex::decode(h).map_err(|_| anyhow::anyhow!("a manifest is not hex")))
            .collect()
    }
}

/// The enclave's E1 answer: it changed the set, or changed nothing (stale/unknown masters only).
const LOG_NOOP: i64 = -72;

/// The record's signature bundle: the enclave's apply reads a QUORUM BUNDLE (version, count, entries),
/// and commit returns this node's ONE entry (`[pk33 | u8 len | DER]`). An entry that does not parse is
/// refused here rather than stored as a record no follower can apply.
fn record_sig_bundle(entry: &[u8]) -> Result<Vec<u8>> {
    let (pk, der) = crate::log_wire::parse_sig_entry(entry)
        .map_err(|e| anyhow::anyhow!("the commit's member signature: {e:#}"))?;
    Ok(crate::quorum_bundle::build(&[(pk.to_vec(), der)]))
}

/// What the producer needs besides the follower's parts.
pub struct ProducerParts<'a> {
    pub enclave: &'a dyn crate::log_producer::ProducerEnclave,
    pub quotes: &'a dyn QuoteSource,
    /// Requests from the API (it answers 503 itself while this node is not producing).
    pub queue: mpsc::Receiver<crate::log_producer::Pending>,
    pub market_id: u32,
    /// P2: how often a non-empty queue is cut into a batch, and the empty-batch interval.
    pub busy: Duration,
    pub idle: Duration,
    /// This node's wall clock, ripple-epoch seconds (S3b compares the attested clock against it).
    pub wall_ripple_secs: fn() -> u64,
    /// P9 E1: the validator manifests to carry into the log, and how often the list is re-read.
    pub manifests: Option<&'a dyn ManifestSource>,
    pub e1_refresh: Duration,
    /// #225 E4: SPV deposit proofs the scanner pooled, carried into the log as DEPOSIT entries.
    pub deposits: Option<crate::log_deposit::SharedPool>,
    /// #225 E6: SPV settle proofs the withdrawal sweep pooled, carried as WITHDRAW_SETTLE entries.
    pub withdrawals: Option<crate::log_withdraw::SharedSettlePool>,
    /// #225 E2: the anchor-only UNL_POLICY re-anchor (off without it).
    pub e2: Option<E2Parts<'a>>,
}

/// E2: the log's trust section, as this node's enclave holds it.
#[async_trait]
pub trait LogTrustSource: Send + Sync {
    async fn section(&self) -> Result<crate::unl_e2::Section>;
}

/// E2: an XCLK proof of the newest validated ledger whose validations this node holds, and its S.
#[async_trait]
pub trait XclkSource: Send + Sync {
    async fn latest(&self) -> Result<(Vec<u8>, u64)>;
}

/// E2: the members' quorum bundle over ONE policy (the log-domain signature of each member's enclave),
/// and how many distinct members are in it.
#[async_trait]
pub trait PolicyQuorum: Send + Sync {
    async fn collect(&self, p: &crate::log_entry::UnlPolicy) -> Result<(Vec<u8>, usize)>;
}

/// The existing #131 §6 collector, on the log domain: every member's own enclave signs, the leader
/// only gathers (it stops once every member answered).
pub struct LogPolicyCollector {
    pub collector: crate::unl_policy::LibP2PUnlPolicyCollector,
    pub members: usize,
}

#[async_trait]
impl PolicyQuorum for LogPolicyCollector {
    async fn collect(&self, p: &crate::log_entry::UnlPolicy) -> Result<(Vec<u8>, usize)> {
        let (bundle, keys) = self.collector.collect_log(p, self.members).await?;
        Ok((bundle, keys.len()))
    }
}

/// The XCLK proof from this node's validation buffer (the clock driver's builder).
pub struct BufferedXclk {
    pub http: reqwest::Client,
    pub urls: Vec<String>,
    pub buffer: std::sync::Arc<std::sync::Mutex<crate::deposit_spv::ValidationBuffer>>,
}

#[async_trait]
impl XclkSource for BufferedXclk {
    async fn latest(&self) -> Result<(Vec<u8>, u64)> {
        crate::attested_clock::latest_xclk(&self.http, &self.urls, &self.buffer).await
    }
}

/// The trust section as this node's enclave holds it (`GET /v1/perp/log/trust`). Unseeded (before
/// log genesis) is an error: there is no policy to extend, so the E2 producer proposes nothing.
#[async_trait]
impl LogTrustSource for EnclaveAdapter {
    async fn section(&self) -> Result<crate::unl_e2::Section> {
        LogTrustSource::section(&self.client).await
    }
}

#[async_trait]
impl LogTrustSource for crate::log_client::LogClient {
    async fn section(&self) -> Result<crate::unl_e2::Section> {
        self.trust()
            .await
            .map_err(|e| anyhow::anyhow!("reading the log trust section: {e}"))?
            .ok_or_else(|| {
                anyhow::anyhow!("the log trust section is not seeded (before log genesis)")
            })
    }
}

/// Kept for tests and for an enclave without the trust read: the enclave before
/// `GET /v1/perp/log/trust` exposed no read of the log's trust section (epoch, digest, pin, dials,
/// proven ledger): `/v1/admin/unl/status` reads this node's own sealed record, not the log's. Without
/// that read the next policy's prev_hash cannot be formed, so the E2 producer reports the gap every
/// cycle instead of guessing (fail closed).
pub struct NoTrustRead;

#[async_trait]
impl LogTrustSource for NoTrustRead {
    async fn section(&self) -> Result<crate::unl_e2::Section> {
        anyhow::bail!(
            "the enclave exposes no read of the log trust section (epoch, digest, pin, dials, \
             proven ledger); the E2 re-anchor cannot be formed"
        )
    }
}

/// What the E2 producer runs against.
pub struct E2Parts<'a> {
    pub trust: &'a dyn LogTrustSource,
    pub proofs: &'a dyn XclkSource,
    pub quorum: &'a dyn PolicyQuorum,
    /// at least this many distinct member signatures, else nothing is proposed (fail closed)
    pub min_signers: usize,
    /// how often the section is checked (and a failed attempt retried)
    pub every: Duration,
    /// the owner-signed dial change, when one is held on this node (`log_unl_dials`); None = anchor-only
    pub owner: Option<OwnerParts<'a>>,
}

/// E2, the owner-signed dial change: what the producer needs to frame one. The step and its combined
/// governance bundle wait in `slot` (filled by the operator's `log_unl_dials` route on this node); the
/// producer re-verifies the bundle against `authority` in THIS enclave's generation before framing.
pub struct OwnerParts<'a> {
    pub slot: crate::unl_e2::OwnerDialSlot,
    pub escrow: [u8; 20],
    pub context: &'a dyn crate::log_allowlist::GovContextSource,
    pub authority: crate::gov_authority::GovAuthority,
}

/// How often a held owner-signed dial change is retried (its anchor must land within
/// `unl_e2::ANCHOR_W` ledgers of the proven S, so it is not left to the re-anchor cadence).
pub const E2_OWNER_RETRY: Duration = Duration::from_secs(20);

/// `PERP_LOG_MAX_BLOBS` (perp_log.h): at most this many side blobs per record.
pub const MAX_SIDE_BLOBS: usize = 16;

/// What one lead entry of a batch is, so the enclave's answer goes back to its source.
#[derive(Debug, Clone, PartialEq, Eq)]
enum LeadKind {
    /// E1, by its blob's hash
    Manifests([u8; 32]),
    /// E4, by its tx id
    Deposit([u8; 32]),
    /// E6, by its escrow Sequence and kind
    Settle(u32, u8),
    /// E2, the anchor-only re-anchor
    UnlPolicy,
    /// E8/E9 (type, blob)
    Gov(u8, Vec<u8>),
}

/// S3b: an attested close time older than this against the wall clock means the clock stalled: begin
/// nothing (the measured honest lag is up to 17 s, 2026-11-18, so the bound sits above it).
pub const S3B_MAX_CLOCK_AGE_SECS: u64 = 20;
/// S3b / begin: this many failed begins in a row → resign (another member may have a working clock).
pub const PRODUCER_STRIKES: u32 = 3;

/// The producer's state across ticks.
#[derive(Default)]
struct ProdState {
    backlog: std::collections::VecDeque<crate::log_producer::Pending>,
    last_batch: Option<Instant>,
    strikes: u32,
    /// the fill band, read once per term
    band: Option<(u64, i64)>,
    /// P9 E1: the last fetched list (as its blob) and when; the blob the ENCLAVE answered for (accepted
    /// = changed its set, or NOOP = nothing to change): it is not carried again until the list changes;
    /// and when a refused E1 may be tried again.
    e1_blob: Option<(Vec<u8>, Instant)>,
    e1_settled: Option<[u8; 32]>,
    e1_retry_at: Option<Instant>,
    /// the seq the C1 hold was last logged for (logged once per held seq)
    held_logged: Option<u64>,
    /// the seq the C1 hold has held at, and since when (a hold past `C1_HOLD_STUCK` is logged as an error)
    held_since: Option<(u64, Instant)>,
    held_stuck_logged: Option<u64>,
    /// the build gate's last hold reason (logged once per change)
    gate_logged: Option<&'static str>,
    /// #225 G5: set-change proposals (E8/E9) held for whichever member leads (every member holds them)
    proposals: crate::log_propose::Book,
    /// upgrade tooling: the quiesce was logged (logged once per quiesce)
    quiesce_logged: bool,
    /// E2: when the trust section is checked next, and a framed entry waiting for a batch without E1
    e2_next: Option<Instant>,
    e2_ready: Option<(Vec<u8>, Vec<u8>)>,
    /// E2: when a held owner-signed dial change is tried next
    e2_owner_next: Option<Instant>,
}

/// E2: the UNL_POLICY lead entry, when a re-anchor is due. Checked every `every`; a failure at any step
/// (no section, no proof, quorum not reached, a pre-check) proposes nothing and is retried next cycle.
/// The batches wait while the members sign (the collector stops once all of them answered): a member's
/// enclave refuses to sign while ITS builder is open, and the leader is a member.
async fn e2_lead(e2: &E2Parts<'_>, ps: &mut ProdState) -> Option<(Vec<u8>, Vec<u8>)> {
    if let Some(r) = ps.e2_ready.as_ref() {
        return Some(r.clone());
    }
    let now = Instant::now();
    // a held owner-signed dial change takes the E2 slot (it changes the dials; a re-anchor waits)
    let owner = e2
        .owner
        .as_ref()
        .and_then(|o| o.slot.lock().ok().and_then(|g| g.clone()).map(|d| (o, d)));
    if owner.is_some() {
        if ps.e2_owner_next.is_some_and(|t| now < t) {
            return None;
        }
        ps.e2_owner_next = Some(now + E2_OWNER_RETRY.min(e2.every));
    } else {
        if ps.e2_next.is_some_and(|t| now < t) {
            return None;
        }
        ps.e2_next = Some(now + e2.every);
    }
    let sec = match e2.trust.section().await {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("log producer E2: {e:#}; retry next cycle");
            return None;
        }
    };
    let (proof, s) = match e2.proofs.latest().await {
        Ok(x) => x,
        Err(e) => {
            tracing::warn!("log producer E2: no XCLK proof ({e:#}); retry next cycle");
            return None;
        }
    };
    if let Some((o, d)) = owner {
        return e2_owner_lead(e2, o, d, &sec, &proof, s, ps).await;
    }
    if !crate::unl_e2::due(&sec, s) {
        return None;
    }
    let p = match crate::unl_e2::anchor_only_policy(&sec, s) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!("log producer E2: {e:#}");
            return None;
        }
    };
    let bundle = match e2.quorum.collect(&p).await {
        Ok((b, n)) if n >= e2.min_signers => b,
        Ok((_, n)) => {
            tracing::warn!(
                signers = n,
                needed = e2.min_signers,
                "log producer E2: the member quorum was not reached; retry next cycle"
            );
            return None;
        }
        Err(e) => {
            tracing::warn!("log producer E2: no member signatures ({e:#}); retry next cycle");
            return None;
        }
    };
    match crate::unl_e2::anchor_only_entry(&sec, &p, &bundle, &proof) {
        Ok(x) => {
            ps.e2_ready = Some(x.clone());
            Some(x)
        }
        Err(e) => {
            tracing::warn!("log producer E2: {e:#}; retry next cycle");
            None
        }
    }
}

/// E2, the owner-signed dial change `d` held on this node. Dropped (the owner re-signs) once it can never
/// apply: the section moved past it, or its anchor fell more than `ANCHOR_W` ledgers below the newest
/// provable S. Otherwise a failure is retried. Framed only through `unl_e2::owner_signed_entry`, which
/// re-runs `GovAuthority::verify` over the log-domain descriptor in this enclave's generation.
async fn e2_owner_lead(
    e2: &E2Parts<'_>,
    o: &OwnerParts<'_>,
    d: crate::unl_e2::OwnerDial,
    sec: &crate::unl_e2::Section,
    proof: &[u8],
    s: u64,
    ps: &mut ProdState,
) -> Option<(Vec<u8>, Vec<u8>)> {
    let drop_held = |why: String| {
        tracing::error!(
            "log producer E2 (owner dial change): dropped, the owner must re-sign: {why}"
        );
        crate::unl_e2::clear_owner_dial(&o.slot, &d);
    };
    if let Err(e) = crate::unl_e2::extends_section(sec, &d.policy) {
        drop_held(format!("{e:#}"));
        return None;
    }
    let anchor = d.policy.pinned_ledger_seq;
    if s > anchor && s - anchor > crate::unl_e2::ANCHOR_W {
        drop_held(format!(
            "its anchor {anchor} is more than {} ledgers below the newest provable ledger {s}",
            crate::unl_e2::ANCHOR_W
        ));
        return None;
    }
    let gen = match o.context.context().await {
        Ok(g) => g,
        Err(e) => {
            tracing::warn!("log producer E2 (owner dial change): {e:#}; retry");
            return None;
        }
    };
    let bundle = match e2.quorum.collect(&d.policy).await {
        Ok((b, n)) if n >= e2.min_signers => b,
        Ok((_, n)) => {
            tracing::warn!(
                signers = n,
                needed = e2.min_signers,
                "log producer E2 (owner dial change): the member quorum was not reached; retry"
            );
            return None;
        }
        Err(e) => {
            tracing::warn!(
                "log producer E2 (owner dial change): no member signatures ({e:#}); retry"
            );
            return None;
        }
    };
    match crate::unl_e2::owner_signed_entry(
        sec,
        &d.policy,
        &bundle,
        proof,
        &d.owner_sigs,
        &o.escrow,
        &gen,
        &o.authority,
    ) {
        Ok(x) => {
            crate::unl_e2::clear_owner_dial(&o.slot, &d);
            tracing::info!(
                epoch = d.policy.epoch,
                quorum_num = d.policy.quorum_num,
                quorum_den = d.policy.quorum_den,
                "log producer E2: the owner-signed dial change is framed"
            );
            ps.e2_ready = Some(x.clone());
            Some(x)
        }
        Err(e) => {
            tracing::warn!("log producer E2 (owner dial change): {e:#}; retry");
            None
        }
    }
}

fn sha(b: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(b).into()
}

/// P9: the E1 lead entry for this batch, if the published list is not yet settled in the enclave. Gated
/// on the enclave's own answer per list (accepted or NOOP), never on a host idea of the set; a refused
/// E1 is retried after `e1_refresh`, a list that cannot be read is retried then too (no spinning).
async fn e1_lead(pp: &ProducerParts<'_>, ps: &mut ProdState) -> Option<(Vec<u8>, Vec<u8>)> {
    let src = pp.manifests?;
    let now = Instant::now();
    if ps.e1_retry_at.is_some_and(|t| now < t) {
        return None;
    }
    if ps
        .e1_blob
        .as_ref()
        .is_none_or(|(_, at)| at.elapsed() >= pp.e1_refresh)
    {
        match src
            .manifests()
            .await
            .and_then(|m| crate::log_entry::manifests_blob(&m))
        {
            Ok(b) => ps.e1_blob = Some((b, now)),
            Err(e) => {
                tracing::warn!("log producer E1: the published validator list is unusable ({e:#}); retry later");
                ps.e1_retry_at = Some(now + pp.e1_refresh);
                return None;
            }
        }
    }
    let (blob, _) = ps.e1_blob.as_ref()?;
    if ps.e1_settled == Some(sha(blob)) {
        return None;
    }
    Some((crate::log_entry::encode_manifests(blob), blob.clone()))
}

pub type ElectionSetup = (
    crate::log_election::ElectionCfg,
    Box<dyn crate::log_election::TermStore>,
);

/// What the log loop tells the election task: this node's enclave head and whether it may stand.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ElectInputs {
    pub head: Option<Head>,
    pub eligible: bool,
}

/// What the log loop asks of the election task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElectCtrl {
    /// A term seen in a peer's APPLIED header.
    ObserveTerm(u64),
    /// Δ3: the enclave refused begin with STALE_TERM, having seen this term.
    StaleTerm(u64),
    /// §3.10: hand leadership to this member.
    #[allow(dead_code)] // an operator handover; no caller yet
    Transfer(PeerId),
    /// Q-P5 / S3b: stop leading now (stop beating, keep the term); the node stands again only if it is
    /// eligible again.
    Resign,
}

/// What the election task tells the log loop: the term this node may produce in, if any.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Leadership {
    pub term: u64,
    pub producing: bool,
    pub leader: Option<PeerId>,
}

/// The log loop's end of the election task.
pub struct ElectionLink {
    pub inputs: tokio::sync::watch::Sender<ElectInputs>,
    pub ctrl: mpsc::Sender<ElectCtrl>,
    pub leadership: tokio::sync::watch::Receiver<Leadership>,
}

/// The election task's end.
pub struct ElectionTask {
    pub setup: ElectionSetup,
    pub inputs: tokio::sync::watch::Receiver<ElectInputs>,
    /// Election messages straight from the transport (never through the log loop).
    pub inbound: mpsc::Receiver<(PeerId, crate::log_election::Msg)>,
    pub ctrl: mpsc::Receiver<ElectCtrl>,
    pub leadership: tokio::sync::watch::Sender<Leadership>,
}

/// Wire an election task to the log loop. `inbound` is the transport's election channel.
pub fn election_pair(
    setup: ElectionSetup,
    inbound: mpsc::Receiver<(PeerId, crate::log_election::Msg)>,
) -> (ElectionLink, ElectionTask) {
    let (it, ir) = tokio::sync::watch::channel(ElectInputs::default());
    let (ct, cr) = mpsc::channel(64);
    let (lt, lr) = tokio::sync::watch::channel(Leadership::default());
    (
        ElectionLink {
            inputs: it,
            ctrl: ct,
            leadership: lr,
        },
        ElectionTask {
            setup,
            inputs: ir,
            inbound,
            ctrl: cr,
            leadership: lt,
        },
    )
}

/// 10d-1b/c: the leader election, in a task of its own so that nothing the log loop does (a catch-up, a
/// rejoin round, the producer's begin/add/commit or a mirror re-sync) can delay a beat, a vote or an ack.
/// Its inputs come from a watch (the latest head and eligibility, never a queue to drain) and its
/// messages straight from the transport. It starts the machine on the first in-log-mode head.
pub async fn run_election(
    t: ElectionTask,
    net: std::sync::Arc<dyn Net>,
    health: std::sync::Arc<LogHealth>,
) {
    let ElectionTask {
        setup,
        inputs,
        mut inbound,
        mut ctrl,
        leadership,
    } = t;
    let mut pending = Some(setup);
    let mut e: Option<crate::log_election::Election> = None;
    let mut n: u64 = 0;
    let mut tick = tokio::time::interval(Duration::from_millis(200));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let mut out = Vec::new();
        tokio::select! {
            _ = tick.tick() => {
                let inp = inputs.borrow().clone();
                if let Some(h) = inp.head.as_ref().filter(|h| h.on) {
                    if e.is_none() {
                        if let Some((cfg, store)) = pending.take() {
                            match crate::log_election::Election::new(cfg, store, h.term, Instant::now()) {
                                Ok(m) => e = Some(m),
                                Err(err) => tracing::error!(
                                    "log election: cannot start ({err:#}); this node will not lead"
                                ),
                            }
                        }
                    }
                }
                if let Some(m) = e.as_mut() {
                    let now = Instant::now();
                    let pos = inp.head.as_ref().map_or((0, 0), |h| (h.term, h.seq));
                    if let Some(h) = &inp.head {
                        m.observe_term(h.term, now);
                    }
                    out = m.tick(now, pos, inp.eligible);
                }
            }
            r = inbound.recv() => match r {
                Some((from, msg)) => {
                    if let Some(m) = e.as_mut() {
                        let inp = inputs.borrow().clone();
                        let pos = inp.head.as_ref().map_or((0, 0), |h| (h.term, h.seq));
                        out = m.on_msg(from, msg, pos, inp.eligible, Instant::now());
                    }
                }
                None => {
                    tracing::error!("log election: inbound channel closed; the election stops");
                    return;
                }
            },
            c = ctrl.recv() => match (c, e.as_mut()) {
                (Some(ElectCtrl::ObserveTerm(t)), Some(m)) => m.observe_term(t, Instant::now()),
                (Some(ElectCtrl::StaleTerm(t)), Some(m)) => m.on_stale_term(t, Instant::now()),
                (Some(ElectCtrl::Transfer(to)), Some(m)) => out = m.transfer(to, Instant::now()),
                (Some(ElectCtrl::Resign), Some(m)) => {
                    let t = m.term();
                    m.on_stale_term(t, Instant::now());
                }
                (Some(_), None) => {}
                (None, _) => {
                    tracing::error!("log election: control channel closed; the election stops");
                    return;
                }
            },
        }
        for msg in out {
            n = n.wrapping_add(1);
            net.publish(Outgoing::election(&msg, n)).await;
        }
        if let Some(m) = e.as_ref() {
            let now = Instant::now();
            let l = Leadership {
                term: m.term(),
                producing: m.producing(now),
                leader: m.leader(),
            };
            leadership.send_if_modified(|cur| {
                if *cur == l {
                    false
                } else {
                    *cur = l;
                    true
                }
            });
            let st = m.status();
            health.update(|s| s.election = Some(st));
        }
    }
}

/// Whether a rejoin round shows this node's enclave out of amnesia: only its own "not amnesic"
/// answer does. An accepted round is still catching up; anything else is unknown.
fn amnesia_ended(r: &crate::log_rejoin::Round) -> bool {
    *r == crate::log_rejoin::Round::NotAmnesic
}

/// F3: whether the follower may apply now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Gate {
    Go,
    Hold(&'static str),
}

/// F3: one local probe before a follow round (`rejoin` with no reports: OK at once when not amnesic, no
/// peer traffic). Returns whether to apply, and what the probe showed about amnesia (`Some(true)` not
/// amnesic, `Some(false)` amnesic, `None` not known). An amnesic enclave applies only with an accepted
/// rejoin (`accepted`): the apply that reaches the rejoin target then ends the amnesia and signs its
/// share. An unanswered probe holds too: an apply would fail the same way, and a restarted enclave
/// must not apply before this node knows whether it is amnesic.
async fn amnesia_gate(
    enc: &dyn crate::log_rejoin::RejoinEnclave,
    accepted: bool,
) -> (Gate, Option<bool>) {
    use crate::log_client::LogOutcome;
    match enc.rejoin(&[]).await {
        Ok(()) => (Gate::Go, Some(true)),
        // before genesis, or halted: the step reports those itself
        Err(LogError::Enclave(LogOutcome::Off | LogOutcome::Halted(_))) => (Gate::Go, None),
        Err(LogError::Enclave(LogOutcome::NotRun))
        | Err(LogError::Http { .. })
        | Err(LogError::Transport(_)) => (Gate::Hold("enclave unavailable"), None),
        Err(LogError::Enclave(_)) if accepted => (Gate::Go, Some(false)),
        Err(LogError::Enclave(_)) => (
            Gate::Hold("amnesic: rejoining before applying (an amnesic apply signs no share)"),
            Some(false),
        ),
    }
}

/// While quiesced (an upgrade is being prepared), a node known not amnesic re-probes its enclave
/// this often, so an enclave restarted under the host shows in the status within seconds, not at
/// the next minute's recheck. One local call; no peer traffic when not amnesic.
const AMNESIA_PROBE_QUIESCED: Duration = CUT_READ_QUIESCED;

/// The log loop's view of this node for the election.
struct ElectState {
    head: Option<Head>,
    in_sync: bool,
    not_amnesic: bool,
    /// S3b: this node's producer could not begin (stalled attested clock); it does not stand until a
    /// batch can be begun again.
    cannot_begin: bool,
}

impl ElectState {
    fn push(&self, link: Option<&ElectionLink>, f: &Follower) {
        let Some(l) = link else { return };
        let v = ElectInputs {
            head: self.head.clone(),
            // the follower's part: not halted, and not yielding over its own head batch (liveness:
            // a stale, promised own head that stays short of NACKs; see Follower::yields_leadership)
            eligible: f.may_stand()
                && self.in_sync
                && self.not_amnesic
                && !self.cannot_begin
                && self.head.as_ref().is_some_and(|h| h.on && !h.fenced),
        };
        l.inputs.send_if_modified(|cur| {
            if *cur == v {
                false
            } else {
                *cur = v;
                true
            }
        });
    }
}

/// Act on the view compare's findings: a minority of one halts this node; the rest are alarms.
///
/// #189: the alarms (a peer odd, a split, a peer reporting two views) are observability only; nothing
/// halts on them. A report of a batch this node's enclave NACKed (it is being retired) raises none of
/// them: only that batch at that seq (see [`ViewBook::made_by_retired`]); every other difference alarms.
fn on_view_events(f: &mut Follower, views: &ViewBook, health: &LogHealth, events: Vec<ViewEvent>) {
    let book = f.witness_book();
    let retired = |seq: u64, chain: &[u8; 32]| book.nacked(seq, chain);
    for e in events {
        if views.made_by_retired(&e, retired) {
            tracing::info!(event = ?e, "log: a view difference at a retired batch; no alarm");
            continue;
        }
        match e {
            ViewEvent::Agreed { seq } => health.update(|s| s.view_agreed_seq = Some(seq)),
            ViewEvent::SelfOdd { seq } => f.halt_view_minority(seq),
            ViewEvent::PeerOdd { seq, peer } => f.alarm(Alarm::ViewPeerOdd { seq, peer }),
            ViewEvent::Split { seq } => f.alarm(Alarm::ViewSplit { seq }),
            ViewEvent::Equivocation { seq, peer } => f.alarm(Alarm::ViewEquivocation { seq, peer }),
        }
    }
}

/// Drive the follower. Peer messages are handled as they arrive (view reports go to the view compare).
/// On each tick: if this node's XRPL node is not in sync, wait; otherwise step, and after an applied
/// entry report this node's view. A round takes at most `FOLLOW_STEPS_PER_ROUND` applied steps and then
/// re-arms itself at once, so catching up never holds the loop: ticks, peer messages and the producer
/// get their turns between the steps.
pub async fn run_follower(
    mut f: Follower,
    mut views: ViewBook,
    mut gate: SyncGate,
    mut inbound: mpsc::Receiver<LogInbound>,
    mut p: LoopParts<'_>,
) {
    let mut ticker = tokio::time::interval(p.tick);
    let mut left_open = LeftOpen::default();
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // S0: a node whose enclave is fenced at start takes no part; repair is an operator action.
    if let Ok(h) = p.enclave.head().await {
        if crate::log_rejoin::start_decision(&h) == crate::log_rejoin::Start::Fenced {
            f.halt_with(Alarm::Fenced, crate::log_client::rc::FENCED);
            p.health.record(&mut f, None, Some(&h), views.hold());
        }
    }
    let mut rejoiner = crate::log_rejoin::Rejoiner::new(Instant::now());
    // F3: a rejoin round was accepted and the enclave has not been seen out of amnesia since (it is
    // catching up to its target, so it may apply)
    let mut rejoin_accepted = false;
    let mut amnesia_probed = Instant::now();
    // upgrade tooling: when this node next gossips its kind-5 capability claim, and its counter
    let mut caps_next = Instant::now();
    let mut caps_n: u64 = 0;
    let link = p.election.take();
    let mut el = ElectState {
        head: None,
        in_sync: false,
        not_amnesic: false,
        cannot_begin: false,
    };
    let mut prod = p.producer.take();
    let mut ps = ProdState::default();
    let mut proposals_in = p.proposals.take();
    let mut drops_in = p.proposal_drops.take();
    let mut prod_tick =
        tokio::time::interval(prod.as_ref().map_or(Duration::from_millis(200), |x| x.busy));
    prod_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    if let Ok(h) = p.enclave.head().await {
        el.head = Some(h);
        el.push(link.as_ref(), &f);
    }
    // The XRPL sync check runs IN FLIGHT beside the loop, never inside an arm: a slow XRPL node must not
    // stall the loop by its timeout.
    let mut xrpl_check: Option<
        std::pin::Pin<Box<dyn std::future::Future<Output = Result<ServerInfo>> + Send + '_>>,
    > = None;
    // O-c: a state transfer runs IN FLIGHT too (it moves megabytes and may run QvE); an installed one
    // whose record is not stored yet is kept until it is.
    let mut xfer_run: Option<XferRun<'_>> = None;
    let mut xfer_installed: Option<crate::log_xfer::Installed> = None;
    let mut xfer_next = Instant::now();
    // upgrade tooling: when the consistent-cut read is due next, and the quiesce flag it was due for
    let mut cut_next = Instant::now();
    let mut cut_q = p.quiesce.is_quiesced();
    // Peer shares wait here for their enclave check, which runs IN FLIGHT (one at a time): a slow enclave
    // must not hold the inbound branch, or the transport's log queue fills and drops messages.
    let mut share_queue: std::collections::VecDeque<UncheckedShare> =
        std::collections::VecDeque::new();
    let mut share_check: Option<ShareCheckRun<'_>> = None;
    let mut share_drops: u64 = 0;
    loop {
        // the election task sees halts, sync and amnesia as they change
        el.push(link.as_ref(), &f);
        if share_check.is_none() {
            if let Some(u) = share_queue.pop_front() {
                share_check = Some(Box::pin(crate::log_follower::check_share(p.enclave, u)));
            }
        }
        tokio::select! {
            m = inbound.recv() => { let _stall = StallGuard::new("inbound");
                if let Some(x) = &m {
                    f.heard_from(x.author);
                }
                match m {
                // the transport routes election messages to the election task; one arriving here
                // (no election task) is dropped
                Some(LogInbound { msg: Parsed::Election(_), .. }) => {}
                // F4: a member found no certificate at seq anywhere: re-send this node's share for it
                Some(LogInbound { msg: Parsed::ShareRequest(seq), .. }) => {
                    if let Some(o) = f.share_to_resend(seq, Instant::now()) {
                        p.net.publish(o).await;
                    }
                }
                // #225 G5: a member's set-change proposal: held for whichever member leads
                Some(LogInbound { msg: Parsed::Propose { kind, blob }, .. }) => {
                    let _ = ps.proposals.add(kind, blob, Instant::now());
                }
                // upgrade tooling: a member's kind-5 capability claim, for this node's producer gate
                Some(LogInbound { author, msg: Parsed::Caps { wd_settle_kind5 } }) => {
                    if let Some(w) = prod.as_ref().and_then(|x| x.withdrawals.as_ref()) {
                        if let Ok(mut pool) = w.lock() {
                            pool.record_member_caps(author, wd_settle_kind5, Instant::now());
                        }
                    }
                }
                // upgrade tooling: a member's kind-6 claim (its own message: see LogGossip::CapsKind6)
                Some(LogInbound { author, msg: Parsed::CapsKind6 { wd_settle_kind6 } }) => {
                    if let Some(w) = prod.as_ref().and_then(|x| x.withdrawals.as_ref()) {
                        if let Ok(mut pool) = w.lock() {
                            pool.record_member_caps_kind6(author, wd_settle_kind6, Instant::now());
                        }
                    }
                }
                Some(LogInbound { author, msg: Parsed::View(r) }) => {
                    let anchor = f.store().last_seq().unwrap_or(0);
                    let ev = views.add(author, r, anchor);
                    on_view_events(&mut f, &views, p.health, ev);
                    p.health.record(&mut f, None, None, views.hold());
                }
                Some(m) => {
                    // a peer's APPLIED header carries its term: a higher one steps this node down
                    if let (Parsed::Applied(s), Some(l)) = (&m.msg, link.as_ref()) {
                        let _ = l.ctrl.try_send(ElectCtrl::ObserveTerm(s.term));
                    }
                    // a peer's share is only queued here: it is checked in the enclave (in flight) before
                    // it is collected
                    if let Some(u) = f.on_inbound_deferred(m) {
                        if share_queue.len() < SHARE_CHECK_QUEUE {
                            share_queue.push_back(u);
                        } else {
                            share_drops = share_drops.saturating_add(1);
                            if share_drops.is_power_of_two() {
                                tracing::warn!(seq = u.seq(), dropped = share_drops, "log: share check queue full; a peer share is dropped (the certificate sweep recovers it)");
                            }
                        }
                    }
                    p.health.record(&mut f, None, None, views.hold());
                }
                None => {
                    tracing::error!("log inbound channel closed; the follower stops");
                    return;
                }
            }},
            Some(lp) = async {
                match proposals_in.as_mut() {
                    Some(r) => r.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                // #225 G5: hold it here and hand it to every member (whoever leads includes it)
                let added = ps.proposals.add(lp.kind, lp.blob.clone(), Instant::now());
                if added == crate::log_propose::Added::New {
                    p.net.publish(Outgoing::propose(lp.kind, &lp.blob)).await;
                    tracing::info!(kind = lp.kind, "log: a set-change proposal is held and gossiped");
                }
                let _ = lp.reply.send(added);
            },
            Some(d) = async {
                match drops_in.as_mut() {
                    Some(r) => r.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                // F2: the operator's drop, on THIS node's book only (nothing is gossiped)
                let dropped = ps.proposals.drop_local(d.hash.as_ref());
                let held = ps.proposals.live(Instant::now());
                p.health.update(|s| s.proposals_held = held);
                let _ = d.reply.send((dropped, held));
            },
            _ = ticker.tick() => {
                let _stall = StallGuard::new("tick");
                // S1: rejoin after every start (and re-probe: an enclave restarted under this host is
                // amnesic again). Independent of XRPL sync; never while halted.
                let quiesced_probe = el.not_amnesic
                    && p.quiesce.is_quiesced()
                    && amnesia_probed.elapsed() >= AMNESIA_PROBE_QUIESCED;
                if f.halted().is_none() && (rejoiner.due(Instant::now()) || quiesced_probe) {
                    let r = crate::log_rejoin::round(p.rejoin_enclave, p.rejoin_net, &p.peers).await;
                    rejoin_accepted = matches!(r, crate::log_rejoin::Round::Accepted { .. });
                    amnesia_probed = Instant::now();
                    el.not_amnesic = amnesia_ended(&r);
                    p.health.record_amnesia(&r);
                    match rejoiner.on_round(&r, Instant::now()) {
                        crate::log_rejoin::Event::Halt(c)
                            if c == crate::log_client::rc::REJOIN_FORK
                                || c == crate::log_client::rc::REJOIN_SET_FORK
                                || c == crate::log_client::rc::REJOIN_ALLOW_FORK =>
                        {
                            f.halt_with(Alarm::RejoinFork, c)
                        }
                        crate::log_rejoin::Event::Halt(c) => f.halt_with(Alarm::Fenced, c),
                        crate::log_rejoin::Event::Stuck { rounds } => f.alarm(Alarm::RejoinStuck { rounds }),
                        crate::log_rejoin::Event::Settled => {
                            if let crate::log_rejoin::Round::Accepted { reports } = r {
                                tracing::info!(reports, "log rejoin accepted; this node leaves amnesia once caught up");
                            }
                        }
                        crate::log_rejoin::Event::None => {}
                    }
                    p.health.record(&mut f, None, None, views.hold());
                }
                // R5': a builder nobody is building in (the producer died between begin and commit)
                if let Ok(open) = p.enclave.builder_open().await {
                    let seq = f.store().last_seq().unwrap_or(0);
                    if let Some(a) = left_open.observe(open, seq) {
                        f.alarm(a);
                        p.health.record(&mut f, None, None, views.hold());
                    }
                }
                // upgrade tooling: the quiesce flag, the held proposals, and the consistent-cut read
                // (sooner while quiesced, and at once when the flag flips), for the status
                {
                    let q = p.quiesce.is_quiesced();
                    let qf = p
                        .quiesce
                        .quiesced_for()
                        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
                    // F2: a proposal the certified log moved past without carrying it leaves the book
                    // (the same rule on every member over its own final_seq; see log_propose)
                    for (kind, h) in ps.proposals.expire_by_log(f.final_seq()) {
                        tracing::warn!(
                            kind,
                            blob_sha256 = %hex::encode(h),
                            ttl_batches = crate::log_propose::SEQ_TTL,
                            "log: a held set-change proposal no batch carried is dropped (the certified log moved on without it; re-submit it if it is still wanted)"
                        );
                    }
                    let held = ps.proposals.live(Instant::now());
                    p.health.update(|s| {
                        s.quiesced = q;
                        s.quiesced_for_ms = qf;
                        s.proposals_held = held;
                    });
                    let now = Instant::now();
                    if q != cut_q || now >= cut_next {
                        cut_q = q;
                        cut_next = now + if q { CUT_READ_QUIESCED } else { CUT_READ_IDLE };
                        read_cut(p.enclave, p.allowlist, q, p.health).await;
                        if let Some(t) = p.trust {
                            read_trust(t, p.health).await;
                        }
                    }
                }
                // upgrade tooling: tell the members what this node's enclave can settle (kinds 5 and
                // 6), so each leader can check that EVERY member is capable before it offers either
                if Instant::now() >= caps_next {
                    if let Some(w) = prod.as_ref().and_then(|x| x.withdrawals.as_ref()) {
                        let (claim, claim6) = w
                            .lock()
                            .map(|pool| {
                                let now = Instant::now();
                                (pool.own_claim(now), pool.own_claim_kind6(now))
                            })
                            .unwrap_or((false, false));
                        caps_n = caps_n.wrapping_add(1);
                        p.net.publish(Outgoing::caps(claim, caps_n)).await;
                        p.net.publish(Outgoing::caps_kind6(claim6, caps_n)).await;
                    }
                    caps_next = Instant::now() + crate::log_withdraw::CAPS_EVERY;
                }
                // F4: certificates the transport dropped are fetched from the peers
                if f.halted().is_none() && f.sweep_certs(p.enclave, p.net, Instant::now()).await > 0 {
                    p.health.record(&mut f, None, None, views.hold());
                }
                // the enclave signs a withdrawal only from a certified head, learned from a certificate
                f.note_head_cert(p.enclave, Instant::now()).await;
                // an own head batch uncertified past twice the live window: retire it with the
                // members' NACKs (it halts as fenced; the state transfer below repairs that)
                if f.halted().is_none() {
                    if f.try_abandon(p.enclave, p.net, Instant::now()).await {
                        views.clear();
                    }
                    p.health.record(&mut f, None, None, views.hold());
                }
                if xrpl_check.is_none() {
                    xrpl_check = Some(p.xrpl.server_info());
                }
                // O-c: an installed transfer's record, then a new transfer for a repairable halt
                if let Some(i) = xfer_installed.take() {
                    let mut head = None;
                    match store_installed(&mut f, p.net, &p.peers, &i).await {
                        Ok(()) => {
                            views.clear();
                            rejoiner = crate::log_rejoin::Rejoiner::new(Instant::now());
                            // #197: the status shows the restarted store together with the enclave's
                            // head, not the head read before the install.
                            head = p.enclave.head().await.ok();
                            if let Some(h) = &head {
                                el.head = Some(h.clone());
                            }
                            // The halt is lifted, but this node's standing is unknown until it is probed
                            // again (as for a restart: restarted => amnesic): it does not stand for
                            // election until the next amnesia probe and sync check say so.
                            el.not_amnesic = false;
                            el.in_sync = false;
                        }
                        Err(e) => {
                            f.alarm(Alarm::XferFailed { why: format!("storing the installed record: {e:#}") });
                            xfer_installed = Some(i);
                        }
                    }
                    p.health.record(&mut f, None, head.as_ref(), views.hold());
                } else if let Some(x) = p.xfer.as_ref() {
                    if xfer_run.is_none() && f.halt_is_repairable() && Instant::now() >= xfer_next {
                        let leader = link.as_ref().and_then(|l| l.leadership.borrow().leader);
                        let mut peers = p.peers.clone();
                        peers.sort_by_key(|q| Some(*q) == leader); // the producing leader never serves: ask it last
                        let (e, n, sp) = (x.enclave, x.net, x.same_platform);
                        tracing::info!(halt = ?f.halted(), "state transfer: taking the certified state from a member");
                        xfer_run = Some(Box::pin(async move { crate::log_xfer::recover(e, n, &peers, sp).await }));
                    }
                }
            }
            c = async { share_check.as_mut().expect("guarded").await }, if share_check.is_some() => {
                share_check = None;
                let _stall = StallGuard::new("share");
                f.on_share_checked(p.enclave, c).await;
                // #282: the first verified share of another member over this node's own batch is the
                // witness its enclave cosigns against (at once, not at the next tick)
                f.cosign_pending(p.enclave, p.net, Instant::now()).await;
                p.health.record(&mut f, None, None, views.hold());
            }
            r = async { xfer_run.as_mut().expect("guarded").await }, if xfer_run.is_some() => {
                xfer_run = None;
                let _stall = StallGuard::new("xfer");
                let x = p.xfer.as_ref().expect("a transfer runs only with its parts");
                let mut head = None;
                match r {
                    Ok(i) => {
                        xfer_next = Instant::now() + x.retry;
                        xfer_installed = Some(i);
                        // #197: the enclave is at the installed head now
                        head = p.enclave.head().await.ok();
                    }
                    Err(crate::log_xfer::XferFail::NotAhead) => {
                        xfer_next = Instant::now() + x.retry;
                    }
                    Err(crate::log_xfer::XferFail::Failed(why)) => {
                        xfer_next = Instant::now() + x.backoff;
                        f.alarm(Alarm::XferFailed { why });
                    }
                }
                p.health.record(&mut f, None, head.as_ref(), views.hold());
            }
            _ = prod_tick.tick(), if prod.is_some() => {
                let (Some(pp), Some(l)) = (prod.as_mut(), link.as_ref()) else { continue };
                let _stall = StallGuard::new("produce");
                produce_tick(&mut f, &mut views, &mut el, l, pp, &mut ps, &p).await;
            }
            r = async { xrpl_check.as_mut().expect("guarded").await }, if xrpl_check.is_some() => {
                xrpl_check = None;
                let _stall = StallGuard::new("follow");
                let verdict = match r {
                    Ok(si) => {
                        let v = gate.evaluate(&si, Instant::now());
                        let st = gate.status(&si, &v);
                        p.health.update(|s| s.sync = st);
                        v
                    }
                    Err(e) => {
                        let v = SyncVerdict::Wait { reason: format!("server_info: {e:#}") };
                        p.health.update(|s| s.sync.verdict = Some(v.clone()));
                        v
                    }
                };
                el.in_sync = verdict == SyncVerdict::InSync;
                if verdict != SyncVerdict::InSync {
                    let w = Step::Wait("this node's XRPL node is not in sync");
                    p.health.record(&mut f, Some(&w), None, views.hold());
                    continue;
                }
                // F3: never apply while the enclave is amnesic with no rejoin accepted: an amnesic
                // enclave applies a live batch but signs no APPLIED share for it, and that share is never
                // signed later. When every member that has not signed the leader's head applies it this
                // way, no certificate for it can form and the leader's next batch waits for one forever
                // (O-a). Once a rejoin is accepted (its target is the highest head the members report)
                // the apply that reaches the target ends the amnesia and signs.
                match amnesia_gate(p.rejoin_enclave, rejoin_accepted).await {
                    (Gate::Go, seen) => {
                        if let Some(not_amnesic) = seen {
                            if not_amnesic {
                                rejoin_accepted = false; // the target is reached; a later amnesia is a restart
                            }
                            el.not_amnesic = not_amnesic;
                            // the status follows this probe too: a rejoin round that ends Accepted may
                            // have ended the amnesia at once (no catching up), and its own record says
                            // amnesic until the next round (`off_recheck` later)
                            p.health.record_amnesic(!not_amnesic);
                        }
                    }
                    (Gate::Hold(why), seen) => {
                        if seen == Some(false) {
                            if el.not_amnesic {
                                tracing::warn!("log: this node's enclave is amnesic (restarted); applies wait for its rejoin");
                                el.not_amnesic = false;
                                p.health.record_amnesia(&crate::log_rejoin::Round::Retry(why.into()));
                            }
                            rejoiner.hurry(Instant::now());
                        }
                        el.push(link.as_ref(), &f);
                        p.health.record(&mut f, Some(&Step::Wait(why)), None, views.hold());
                        continue;
                    }
                }
                if let Some(l) = link.as_ref() {
                    let lead = l.leadership.borrow().clone();
                    f.set_leading(lead.producing);
                    f.set_term(lead.term);
                } else {
                    f.set_leading(false);
                }
                let mut applied = 0usize;
                loop {
                    let step = f.step(p.enclave, p.net, Instant::now()).await;
                    if let Step::Applied { seq } = step {
                        // a proposal the log carried leaves this member's book too (only the leader
                        // settles it at add; without this a member held its copy until the TTL)
                        if ps.proposals.len() > 0 {
                            if let Ok(Some(r)) = f.store().get(seq) {
                                ps.proposals.settle_carried(&r.side_blobs);
                            }
                        }
                        if let Ok(v) = p.enclave.view().await {
                            if v.seq == seq {
                                let r = ViewReport { seq, chain_hash: v.chain_hash, digest: v.digest };
                                p.net.publish(Outgoing::view(&r)).await;
                                let ev = views.add(p.me, r, seq);
                                on_view_events(&mut f, &views, p.health, ev);
                            }
                        }
                    }
                    let head = p.enclave.head().await.ok();
                    if let Some(h) = &head {
                        el.head = Some(h.clone());
                        el.push(link.as_ref(), &f);
                    }
                    p.health.record(&mut f, Some(&step), head.as_ref(), views.hold());
                    if !matches!(step, Step::Applied { .. }) || f.halted().is_some() {
                        break;
                    }
                    applied = applied.saturating_add(1);
                    if applied >= FOLLOW_STEPS_PER_ROUND {
                        // yield the loop to tick, inbound and produce; the next round starts at once
                        xrpl_check = Some(p.xrpl.server_info());
                        break;
                    }
                }
            }
        }
    }
}

/// O-c: a state transfer in flight.
type XferRun<'a> = std::pin::Pin<
    Box<
        dyn std::future::Future<
                Output = Result<crate::log_xfer::Installed, crate::log_xfer::XferFail>,
            > + Send
            + 'a,
    >,
>;

/// O-c: store the installed head's record (from the member that sent the state, else any member; it must
/// be the record at that seq with that chain hash) and restart the follower there.
async fn store_installed(
    f: &mut Follower,
    net: &dyn Net,
    peers: &[PeerId],
    i: &crate::log_xfer::Installed,
) -> Result<()> {
    let mut order = vec![i.peer];
    order.extend(peers.iter().copied().filter(|q| *q != i.peer));
    for q in order {
        let Ok(Some(body)) = net.fetch(FetchKind::Record, i.seq, q).await else {
            continue;
        };
        let Ok(r) = crate::log_store::decode_record(&body) else {
            continue;
        };
        if r.seq != i.seq || r.chain_hash != i.chain_hash {
            continue;
        }
        let aside = f.reinstalled(&r, &i.cert, i.peer)?;
        tracing::info!(seq = i.seq, aside = %aside.display(), "state transfer: the store restarts at the installed head");
        return Ok(());
    }
    bail!(
        "no member served the record at seq {} with the installed chain hash",
        i.seq
    )
}

/// 10d-1d: the loop runs the producer to completion inside one branch, so at a tick no batch of this
/// process is open. A builder seen open at two ticks in a row was left open; one tick is not enough
/// (the enclave may be answering a begin that raced the tick on another connection).
#[derive(Debug, Default)]
struct LeftOpen {
    ticks: u32,
    raised: bool,
}

impl LeftOpen {
    /// One tick's observation; the alarm to raise, once per episode.
    fn observe(&mut self, open: bool, seq: u64) -> Option<Alarm> {
        if !open {
            *self = LeftOpen::default();
            return None;
        }
        self.ticks = self.ticks.saturating_add(1);
        if self.ticks >= 2 && !self.raised {
            self.raised = true;
            return Some(Alarm::BatchLeftOpen { seq });
        }
        None
    }
}

/// A node-loop branch that runs longer than this is logged: the loop is one task, so while one branch
/// awaits (a peer fetch, the enclave) the producer and the follower both wait.
const LOOP_STALL_WARN: Duration = Duration::from_secs(2);

/// A C1 hold that lasts this long is logged as an error: it is twice the enclave's live-application
/// window (PERP_LOG_LAG_SECS = 60), after which no member can still sign either batch at the held seq.
const C1_HOLD_STUCK: Duration = Duration::from_secs(120);

/// Applied steps one follow round takes before it yields the node loop. A follower that is behind gets
/// `Applied` from every step, so an unbounded round never returned: the tick (rejoin, R5', certificate
/// sweep), inbound and produce branches starved, and final_seq froze. One step is already a full enclave
/// apply (with its seal), so a count of one bounds the round by one apply's latency whatever the enclave's
/// speed, and it does not depend on the clock. The next round is re-armed at once (the XRPL sync check is
/// started again), so catching up still moves one seq per loop turn without waiting for a tick.
const FOLLOW_STEPS_PER_ROUND: usize = 1;

/// Peer APPLIED shares waiting for their enclave check. The inbound branch only queues them; one check
/// runs in flight beside the loop. A share that finds the queue full is dropped like one the transport
/// dropped: the certificate sweep (F4) and the share re-send recover it.
const SHARE_CHECK_QUEUE: usize = 64;

type ShareCheckRun<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = ShareCheck> + Send + 'a>>;

/// Logs, when dropped, a node-loop branch that ran longer than [`LOOP_STALL_WARN`].
struct StallGuard {
    branch: &'static str,
    since: Instant,
}

impl StallGuard {
    fn new(branch: &'static str) -> Self {
        StallGuard {
            branch,
            since: Instant::now(),
        }
    }
}

impl Drop for StallGuard {
    fn drop(&mut self) {
        let took = self.since.elapsed();
        if took > LOOP_STALL_WARN {
            tracing::warn!(
                branch = self.branch,
                took_ms = u64::try_from(took.as_millis()).unwrap_or(u64::MAX),
                "log loop: one branch held the node loop"
            );
        }
    }
}

fn answer_all(
    backlog: &mut std::collections::VecDeque<crate::log_producer::Pending>,
    r: crate::log_producer::Reply,
) {
    for p in backlog.drain(..) {
        let _ = p.reply.send(r.clone());
    }
}

/// One producer tick (P2/P3/P5/P7): while this node is the producing leader, cut the queue into a batch
/// (or an empty one after `idle`), build it, store it, and only then answer the requests.
async fn produce_tick(
    f: &mut Follower,
    views: &mut ViewBook,
    el: &mut ElectState,
    link: &ElectionLink,
    pp: &mut ProducerParts<'_>,
    ps: &mut ProdState,
    p: &LoopParts<'_>,
) {
    use crate::log_producer::{BatchEnd, BatchIn, BeginFail, Reply};
    while let Ok(x) = pp.queue.try_recv() {
        ps.backlog.push_back(x);
    }
    let lead = link.leadership.borrow().clone();
    // Upgrade tooling: a quiesced producer begins nothing (no orders, no idle tick, no lead entries).
    // Read once here, at the start of the step: a batch already begun in an earlier step was committed
    // within it, so a quiesce never leaves a batch open.
    if lead.producing
        && f.halted().is_none()
        && !crate::log_quiesce::producer_may_begin(p.quiesce.is_quiesced())
    {
        if !ps.quiesce_logged {
            ps.quiesce_logged = true;
            tracing::warn!(
                "log producer: QUIESCED by the operator; no new batch from this node until resumed"
            );
        }
        answer_all(
            &mut ps.backlog,
            Reply::Failed(crate::log_quiesce::REFUSAL.into()),
        );
        return;
    }
    if ps.quiesce_logged {
        ps.quiesce_logged = false;
        tracing::warn!("log producer: resumed by the operator");
    }
    if !lead.producing || f.halted().is_some() {
        ps.band = None;
        p.health.update(|s| s.producer_waits_cert = None);
        answer_all(&mut ps.backlog, Reply::NotLeader);
        // a node that resigned for a stalled clock stands again once the clock moves
        if el.cannot_begin && f.halted().is_none() {
            if let Ok(t) = pp.enclave.attested_close_time().await {
                if t > 0 && (pp.wall_ripple_secs)().saturating_sub(t) <= S3B_MAX_CLOCK_AGE_SECS {
                    el.cannot_begin = false;
                    el.push(Some(link), f);
                }
            }
        }
        return;
    }
    // C1: members disagree on the state with no majority: hold the next batch
    if let Some((seq, groups)) = views.hold_at() {
        let since = match ps.held_since {
            Some((q, t)) if q == seq => t,
            _ => {
                let t = Instant::now();
                ps.held_since = Some((seq, t));
                t
            }
        };
        if since.elapsed() >= C1_HOLD_STUCK && ps.held_stuck_logged != Some(seq) {
            ps.held_stuck_logged = Some(seq);
            tracing::error!(
                seq,
                held_secs = since.elapsed().as_secs(),
                "log producer: C1 hold has not cleared — members hold different uncertified batches at this \
                 seq. Each can be certified only by a member that applies it within the enclave's live \
                 window; once every copy is older than that window no certificate can form and the log \
                 does not move without recovery"
            );
        }
        if ps.held_logged != Some(seq) {
            ps.held_logged = Some(seq);
            let groups: Vec<Vec<String>> = groups
                .iter()
                .map(|g| g.iter().map(|p| p.to_string()).collect())
                .collect();
            tracing::warn!(
                seq,
                ?groups,
                "log producer: C1 hold — the views at this seq disagree with no majority yet"
            );
        }
        return;
    }
    ps.held_logged = None;
    ps.held_since = None;
    // O-a: no batch S+1 before batch S is certified by 2 of 3 members. A leader cut off from the others
    // then strands at most its last batch (the orphan); it never builds a chain nobody else holds.
    let waits = f.store().last_seq().filter(|&s| !f.has_cert(s));
    p.health.update(|s| s.producer_waits_cert = waits);
    if waits.is_some() {
        return;
    }
    // Term start: adopt a member's batch at the next seq, or build only with a member at this node's head
    // that can co-sign (Follower::prepare_build). Without it a new leader built a second batch at a seq
    // a member already held, and with the third member behind neither batch could ever be certified.
    match f
        .prepare_build(p.enclave, p.net, lead.term, Instant::now())
        .await
    {
        crate::log_follower::BuildGate::Go => {
            ps.gate_logged = None;
        }
        crate::log_follower::BuildGate::Adopted { seq } => {
            ps.gate_logged = None;
            if let Ok(v) = p.enclave.view().await {
                if v.seq == seq {
                    let r = ViewReport {
                        seq,
                        chain_hash: v.chain_hash,
                        digest: v.digest,
                    };
                    p.net.publish(Outgoing::view(&r)).await;
                    let ev = views.add(p.me, r, seq);
                    on_view_events(f, views, p.health, ev);
                }
            }
            p.health
                .record(f, Some(&Step::Applied { seq }), None, views.hold());
            return;
        }
        crate::log_follower::BuildGate::Hold(why) => {
            if ps.gate_logged != Some(why) {
                ps.gate_logged = Some(why);
                tracing::warn!(
                    term = lead.term,
                    "log producer: holding the next batch ({why})"
                );
            }
            return;
        }
    }
    let idle_due = ps.last_batch.is_none_or(|t| t.elapsed() >= pp.idle);
    let deposits_ready = pp.deposits.as_ref().is_some_and(|d| {
        d.lock()
            .unwrap_or_else(|e| e.into_inner())
            .has_ready(Instant::now())
    });
    let settles_ready = pp.withdrawals.as_ref().is_some_and(|w| {
        w.lock()
            .unwrap_or_else(|e| e.into_inner())
            .has_ready(Instant::now())
    });
    if ps.backlog.is_empty()
        && !idle_due
        && ps.proposals.len() == 0
        && !deposits_ready
        && !settles_ready
    {
        return;
    }
    let strike = |ps: &mut ProdState, el: &mut ElectState, f: &Follower, why: String| {
        ps.strikes = ps.strikes.saturating_add(1);
        tracing::warn!(
            strikes = ps.strikes,
            "log producer: no batch this tick ({why})"
        );
        if ps.strikes >= PRODUCER_STRIKES {
            tracing::error!("log producer: {PRODUCER_STRIKES} ticks without a batch; resigning");
            ps.strikes = 0;
            el.cannot_begin = true;
            el.push(Some(link), f);
            let _ = link.ctrl.try_send(ElectCtrl::Resign);
        }
    };
    // S3b: never begin on a stalled attested clock
    let close = match pp.enclave.attested_close_time().await {
        Ok(t) if t > 0 => t,
        Ok(_) => return strike(ps, el, f, "no attested clock yet".into()),
        Err(e) => return strike(ps, el, f, format!("attested clock unreadable: {e:#}")),
    };
    let age = (pp.wall_ripple_secs)().saturating_sub(close);
    if age > S3B_MAX_CLOCK_AGE_SECS {
        return strike(
            ps,
            el,
            f,
            format!("attested clock {age} s behind the wall clock"),
        );
    }
    let band = match ps.band {
        Some((t, b)) if t == lead.term => b,
        _ => match pp.enclave.fill_band_bp().await {
            Ok(b) => {
                ps.band = Some((lead.term, b));
                b
            }
            Err(e) => return strike(ps, el, f, format!("fill band unreadable: {e:#}")),
        },
    };
    let (blob, pin) = match pp.quotes.quote(close).await {
        Ok(q) => q,
        Err(e) => return strike(ps, el, f, format!("no quote: {e:#}")),
    };
    let e1 = e1_lead(pp, ps).await;
    // #225 G5: the held set-change proposals go last; an E8 closes its batch, so that batch takes no orders
    let (gov, has_e8) = ps.proposals.for_batch(Instant::now());
    let mut leads: Vec<(LeadKind, Vec<u8>, Vec<u8>)> = Vec::new();
    // E2 is formed over the section as it stands; an E1 in the same batch would change the section's
    // digest under it, so a ready E2 waits for a batch without one
    let carry_e1 = e1.is_some();
    if let Some((e, b)) = e1 {
        leads.push((LeadKind::Manifests(sha(&b)), e, b));
    }
    if !carry_e1 {
        if let Some(e2) = pp.e2.as_ref() {
            if let Some((e, b)) = e2_lead(e2, ps).await {
                leads.push((LeadKind::UnlPolicy, e, b));
            }
        }
    }
    // E4: the pooled deposit proofs, oldest ledger first, in the side-blob slots E1 and the
    // proposals leave free (every lead entry has a blob)
    if let Some(d) = pp.deposits.as_ref() {
        let room = MAX_SIDE_BLOBS.saturating_sub(leads.len() + gov.len());
        let ds = d
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .for_batch(Instant::now(), room);
        for l in ds {
            leads.push((LeadKind::Deposit(l.tx_id), l.entry, l.blob));
        }
    }
    // E6: the pooled withdrawal settle proofs, lowest escrow Sequence first, in the slots left
    if let Some(w) = pp.withdrawals.as_ref() {
        let room = MAX_SIDE_BLOBS.saturating_sub(leads.len() + gov.len());
        let ws = w
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .for_batch(Instant::now(), room);
        for l in ws {
            leads.push((LeadKind::Settle(l.sequence, l.kind), l.entry, l.blob));
        }
    }
    for (e, b) in gov {
        leads.push((LeadKind::Gov(e[0], b.clone()), e, b));
    }
    // E3 bindings in the queue take the side-blob slots the lead entries left
    let reqs = if has_e8 {
        Vec::new()
    } else {
        crate::log_producer::take_for_batch(
            &mut ps.backlog,
            crate::log_producer::MAX_REQS_PER_BATCH,
            MAX_SIDE_BLOBS.saturating_sub(leads.len()),
        )
    };
    let input = BatchIn {
        term: lead.term,
        market_id: pp.market_id,
        quote_blob: &blob,
        pin,
        fill_band_bp: band,
        lead: leads
            .iter()
            .map(|(_, e, b)| (e.clone(), b.clone()))
            .collect(),
    };
    match crate::log_producer::produce(pp.enclave, input, reqs).await {
        BatchEnd::Committed {
            committed,
            head,
            replies,
            findings,
            side_blobs,
            lead: lead_out,
        } => {
            ps.strikes = 0;
            ps.last_batch = Some(Instant::now());
            for ((kind, _, _), r) in leads.iter().zip(&lead_out) {
                match kind {
                    // #225 G5: every proposal the enclave answered (accepted or refused) leaves the book
                    LeadKind::Gov(kind, b) => {
                        match r {
                            Ok(()) => tracing::info!(
                                seq = head.seq,
                                kind,
                                "log producer: a set-change proposal is in the log"
                            ),
                            Err(c) => tracing::warn!(
                                code = c,
                                kind,
                                "log producer: the enclave refused a set-change proposal; dropped"
                            ),
                        }
                        ps.proposals.settle(b);
                    }
                    LeadKind::UnlPolicy => {
                        ps.e2_ready = None;
                        match r {
                            Ok(()) => tracing::info!(
                                seq = head.seq,
                                "log producer E2: the trust section is re-anchored"
                            ),
                            Err(c) => tracing::warn!(
                                code = c,
                                "log producer E2: refused; retry next cycle"
                            ),
                        }
                    }
                    LeadKind::Manifests(h) => match r {
                        Ok(()) => {
                            tracing::info!(
                                seq = head.seq,
                                "log producer E1: validator manifests carried into the log"
                            );
                            ps.e1_settled = Some(*h);
                        }
                        Err(LOG_NOOP) => ps.e1_settled = Some(*h),
                        Err(c) => {
                            tracing::warn!(code = c, "log producer E1: refused; retry later");
                            ps.e1_retry_at = Some(Instant::now() + pp.e1_refresh);
                        }
                    },
                    LeadKind::Settle(sequence, kind) => {
                        let Some(w) = pp.withdrawals.as_ref() else {
                            continue;
                        };
                        let v = w.lock().unwrap_or_else(|e| e.into_inner()).answer(
                            *sequence,
                            *kind,
                            *r,
                            Instant::now(),
                        );
                        use crate::log_withdraw::SettleVerdict as V;
                        match (v, r) {
                            (V::Carried, _) => tracing::info!(
                                seq = head.seq,
                                sequence,
                                kind,
                                "log producer E6: a withdrawal settle is in the log"
                            ),
                            (V::Gone, _) => {}
                            (V::Flip(k), _) => tracing::warn!(
                                sequence,
                                kind,
                                next = k,
                                "log producer E6: the proof shows the other outcome; proposing it as                                  that kind"
                            ),
                            (V::NeedsHistorical, _) => tracing::info!(
                                sequence,
                                "log producer E6: the landed ledger is below the pin; the sweep                                  builds the historical proof"
                            ),
                            (V::Retry, Err(c)) => tracing::warn!(
                                code = c,
                                sequence,
                                kind,
                                "log producer E6: the enclave refused a settle for now; retry later"
                            ),
                            (_, Err(c)) => tracing::error!(
                                code = c,
                                sequence,
                                kind,
                                "log producer E6: the enclave refused a settle for good; backing off                                  (an operator should look if it repeats)"
                            ),
                            _ => {}
                        }
                    }
                    LeadKind::Deposit(tx) => {
                        let Some(d) = pp.deposits.as_ref() else {
                            continue;
                        };
                        let v = d.lock().unwrap_or_else(|e| e.into_inner()).answer(
                            tx,
                            *r,
                            Instant::now(),
                        );
                        let tx = hex::encode_upper(tx);
                        match (v, r) {
                            (crate::log_deposit::Verdict::Carried, _) => tracing::info!(
                                seq = head.seq,
                                tx = %tx,
                                "log producer E4: a deposit is in the log"
                            ),
                            (crate::log_deposit::Verdict::AlreadyCredited, _) => {}
                            (crate::log_deposit::Verdict::Retry, Err(c)) => tracing::warn!(
                                code = c,
                                tx = %tx,
                                "log producer E4: the enclave refused a deposit for now; retry later"
                            ),
                            (_, Err(c)) => tracing::warn!(
                                code = c,
                                tx = %tx,
                                "log producer E4: the enclave refused a deposit for good; it needs \
                                 reconciliation"
                            ),
                            _ => {}
                        }
                    }
                }
            }
            for x in findings {
                let crate::log_producer::Finding::MatcherRefused { taker, code } = x;
                f.alarm(Alarm::MatcherRefused {
                    seq: head.seq,
                    taker,
                    code,
                });
            }
            let sig_bundle = match record_sig_bundle(&committed.sig) {
                Ok(b) => b,
                Err(e) => {
                    // committed and sealed, but not as a record anyone can apply: as a store failure
                    let why = format!("committed, but {e:#}");
                    tracing::error!("log producer WEDGED ({why}): this node stops and resigns");
                    f.halt_with(
                        Alarm::ProducerWedged { seq: head.seq, why },
                        crate::log_client::rc::PRODUCER_WEDGED,
                    );
                    let _ = link.ctrl.try_send(ElectCtrl::Resign);
                    for (tx, r) in replies {
                        let _ = tx.send(match r {
                            Ok(_) => Reply::Failed("committed but not stored on this node".into()),
                            Err(refusal) => refusal,
                        });
                    }
                    el.push(Some(link), f);
                    p.health.record(f, None, Some(&head), views.hold());
                    return;
                }
            };
            let rec = crate::log_store::LogRecord {
                seq: head.seq,
                chain_hash: head.chain_hash,
                market_id: pp.market_id,
                batch: committed.batch,
                quote_blob: blob,
                side_blobs,
                sig_bundle,
            };
            let out = crate::log_client::Applied {
                share: committed.cert,
                view: Some(committed.view),
            };
            let step = f.finish_own(p.enclave, p.net, rec, out).await;
            let stored = matches!(step, Step::Applied { .. });
            if stored {
                // this node's own view report, as after any applied seq (C1)
                let r = ViewReport {
                    seq: head.seq,
                    chain_hash: head.chain_hash,
                    digest: committed.view,
                };
                p.net.publish(Outgoing::view(&r)).await;
                let ev = views.add(p.me, r, head.seq);
                on_view_events(f, views, p.health, ev);
            } else {
                // P7: committed in the enclave but not durable here: no success reply, stop (sticky)
                f.halt_with(
                    Alarm::StoreFailed { seq: head.seq },
                    crate::log_client::rc::PRODUCER_WEDGED,
                );
                let _ = link.ctrl.try_send(ElectCtrl::Resign);
            }
            // Q3: answers only now, after the store
            for (tx, r) in replies {
                let _ = tx.send(match r {
                    Ok(order_id) if stored => Reply::Committed {
                        order_id,
                        seq: head.seq,
                        term: head.term,
                        chain_hash: head.chain_hash,
                    },
                    Ok(_) => Reply::Failed("committed but not stored on this node".into()),
                    Err(refusal) => refusal,
                });
            }
            el.head = Some(head.clone());
            el.push(Some(link), f);
            p.health.record(f, Some(&step), Some(&head), views.hold());
        }
        BatchEnd::NotBegun { why, reqs } => {
            for r in reqs.into_iter().rev() {
                ps.backlog.push_front(r);
            }
            match why {
                BeginFail::StaleTerm => {
                    // Δ3: the enclave saw a higher term: step down (its term, from the head)
                    let t = pp
                        .enclave
                        .head()
                        .await
                        .map_or(lead.term, |h| h.term.max(lead.term));
                    let _ = link.ctrl.try_send(ElectCtrl::StaleTerm(t));
                    answer_all(&mut ps.backlog, Reply::NotLeader);
                }
                BeginFail::NotNow(c) => strike(ps, el, f, format!("begin refused {c}")),
                BeginFail::Book(e) | BeginFail::Other(e) => strike(ps, el, f, e),
            }
        }
        BatchEnd::Wedged { why, findings } => {
            let seq = f.store().last_seq().unwrap_or(0);
            for x in findings {
                let crate::log_producer::Finding::MatcherRefused { taker, code } = x;
                f.alarm(Alarm::MatcherRefused { seq, taker, code });
            }
            tracing::error!(
                "log producer WEDGED ({why}): this node stops and resigns; an operator must restart \
                 its enclave (the open batch is unsealed and dropped) and the node then rejoins"
            );
            // Q-P5 (1)(4): sticky stop, the alarm names the wedge; (2) resign independently of it
            f.halt_with(
                Alarm::ProducerWedged { seq, why },
                crate::log_client::rc::PRODUCER_WEDGED,
            );
            let _ = link.ctrl.try_send(ElectCtrl::Resign);
            answer_all(&mut ps.backlog, Reply::NotLeader);
            el.push(Some(link), f);
            p.health.record(f, None, None, views.hold());
        }
    }
}

/// The member peers the follower fetches from: every member except this node.
pub fn other_members(members: &[PeerId], me: &PeerId) -> Vec<PeerId> {
    members.iter().filter(|p| *p != me).copied().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #282 (b): the NACK server never asks its enclave for a NACK over a batch this node holds another
    /// member's share for (it applies the batch on that share); every other batch is asked as before.
    #[tokio::test]
    async fn the_nack_server_declines_a_batch_it_holds_a_witness_for() {
        use crate::log_transport::{NackAsk, NackRequest, NackResponse};
        use axum::{routing::post, Json, Router};
        use sha2::{Digest, Sha256};
        use std::sync::atomic::{AtomicU64, Ordering};
        let asked = std::sync::Arc::new(AtomicU64::new(0));
        let a2 = asked.clone();
        let app = Router::new().route(
            "/v1/perp/log/nack",
            post(move |Json(_): Json<serde_json::Value>| {
                let a2 = a2.clone();
                async move {
                    a2.fetch_add(1, Ordering::SeqCst);
                    Json(serde_json::json!({"status":"success","nack":"ab".repeat(crate::log_client::NACK_LEN)}))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let book = crate::log_follower::WitnessBook::default();
        let batch = |seq: u64| {
            let mut b = vec![0u8; 64];
            b[8..16].copy_from_slice(&seq.to_be_bytes());
            b
        };
        let held = batch(7);
        book.insert(7, Sha256::digest(&held).into());
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(serve_nacks(
            EnclaveAdapter {
                client: crate::log_client::LogClient::new(&format!("http://{addr}/v1")).unwrap(),
                account_id: "0x11".into(),
                session_key: [1; 32],
            },
            rx,
            book.clone(),
        ));
        let ask = |b: Vec<u8>| {
            let tx = tx.clone();
            async move {
                let (reply, r) = tokio::sync::oneshot::channel();
                tx.send(NackAsk {
                    req: NackRequest {
                        batch: b,
                        sig_bundle: vec![1],
                    },
                    reply,
                })
                .await
                .unwrap();
                r.await.unwrap()
            }
        };
        assert_eq!(
            ask(held.clone()).await,
            NackResponse::None,
            "held: declined"
        );
        assert_eq!(asked.load(Ordering::SeqCst), 0, "its enclave was not asked");
        // another batch at the same seq (another chain) is not the held one
        let mut other = held.clone();
        other[40] = 1;
        assert!(matches!(ask(other).await, NackResponse::Nack(_)));
        assert!(matches!(ask(batch(8)).await, NackResponse::Nack(_)));
        assert_eq!(asked.load(Ordering::SeqCst), 2);
        // #189: a signed NACK is noted by the batch it names (its seq and chain hash)
        assert!(
            book.nacked(u64::from_be_bytes([0xab; 8]), &[0xab; 32]),
            "the NACK server notes the batch its enclave NACKed"
        );
        assert!(!book.nacked(7, &Sha256::digest(&held).into()));
    }

    fn head(on: bool) -> Probe {
        Probe::Head(Head {
            seq: 0,
            t_batch: 0,
            chain_hash: [0; 32],
            term: 0,
            fenced: false,
            on,
        })
    }

    const ALL: LogConfig = LogConfig {
        member_peers: true,
        store_dir: true,
        signer: true,
        vault: false,
    };

    #[test]
    fn log_mode_refuses_to_start_with_the_vault_flags() {
        let vault = LogConfig { vault: true, ..ALL };
        let e = startup_decision(&head(true), &vault)
            .unwrap_err()
            .to_string();
        assert!(e.contains("--vault-mm/--vault-dn"), "{e}");
        // Before genesis the vault still runs (legacy trading), with or without the log configured.
        assert_eq!(
            startup_decision(&head(false), &vault).unwrap(),
            Setup::Follow
        );
        assert_eq!(
            startup_decision(&Probe::Absent, &vault).unwrap(),
            Setup::Legacy
        );
    }

    #[test]
    fn every_halt_refuses_trading_and_a_following_node_does_not() {
        use crate::log_client::{rc, LogOutcome};
        assert!(!LogHealth::new("follow").refuses_trading());
        // Every code the follower halts on (the Halted class), each on its own. (A transient such as STALE
        // never latches a halt: log_follower's stale tests assert halted() stays None.)
        for code in [
            rc::DIVERGED,
            rc::FENCED,
            rc::PROLOGUE_FAILED,
            rc::ERR_FENCED,
        ] {
            assert!(matches!(LogOutcome::from_rc(code), LogOutcome::Halted(_)));
            let h = LogHealth::new("follow");
            h.update(|s| s.halted = Some(code));
            assert!(h.refuses_trading(), "halted on {code} must refuse");
        }
    }

    #[test]
    fn log_mode_refuses_to_start_unless_every_piece_is_configured() {
        assert_eq!(startup_decision(&head(true), &ALL).unwrap(), Setup::Follow);
        for (c, missing) in [
            (
                LogConfig {
                    member_peers: false,
                    ..ALL
                },
                "--member-peers",
            ),
            (
                LogConfig {
                    store_dir: false,
                    ..ALL
                },
                "--log-store-dir",
            ),
            (
                LogConfig {
                    signer: false,
                    ..ALL
                },
                "local signer",
            ),
            (
                LogConfig {
                    member_peers: false,
                    store_dir: false,
                    signer: false,
                    vault: false,
                },
                "--member-peers",
            ),
        ] {
            let e = startup_decision(&head(true), &c).unwrap_err().to_string();
            assert!(
                e.contains("refusing to start") && e.contains(missing),
                "{e}"
            );
        }
    }

    #[test]
    fn before_genesis_a_complete_node_follows_a_bare_node_runs_and_a_partial_one_refuses() {
        assert_eq!(startup_decision(&head(false), &ALL).unwrap(), Setup::Follow);
        let bare = LogConfig {
            member_peers: false,
            store_dir: false,
            signer: true,
            vault: false,
        };
        assert_eq!(
            startup_decision(&head(false), &bare).unwrap(),
            Setup::Legacy
        );
        // Member peers alone (no log store) is the pre-log hardening; it runs.
        let members_only = LogConfig {
            member_peers: true,
            store_dir: false,
            signer: true,
            vault: false,
        };
        assert_eq!(
            startup_decision(&head(false), &members_only).unwrap(),
            Setup::Legacy
        );
        let partial = LogConfig {
            member_peers: false,
            store_dir: true,
            signer: true,
            vault: false,
        };
        assert!(startup_decision(&head(false), &partial)
            .unwrap_err()
            .to_string()
            .contains("--member-peers"));
    }

    #[test]
    fn an_enclave_without_the_log_runs_as_before() {
        let bare = LogConfig {
            member_peers: false,
            store_dir: false,
            signer: false,
            vault: false,
        };
        assert_eq!(
            startup_decision(&Probe::Absent, &bare).unwrap(),
            Setup::Legacy
        );
        assert_eq!(
            startup_decision(&Probe::Absent, &ALL).unwrap(),
            Setup::Legacy
        );
    }

    struct Seq(Mutex<Vec<Result<Probe, LogError>>>, Mutex<u32>);

    #[async_trait]
    impl ProbeSource for Seq {
        async fn probe(&self) -> Result<Probe, LogError> {
            *self.1.lock().unwrap() += 1;
            let mut v = self.0.lock().unwrap();
            if v.len() > 1 {
                v.remove(0)
            } else {
                match &v[0] {
                    Ok(p) => Ok(p.clone()),
                    Err(_) => Err(LogError::Transport("down".into())),
                }
            }
        }
    }

    fn down() -> Result<Probe, LogError> {
        Err(LogError::Transport("down".into()))
    }

    #[tokio::test]
    async fn an_unreadable_mode_is_retried_then_refused_never_guessed() {
        let s = Seq(
            Mutex::new(vec![down(), down(), Ok(head(true))]),
            Mutex::new(0),
        );
        assert_eq!(
            probe_at_startup(&s, 5, Duration::ZERO).await.unwrap(),
            head(true)
        );
        let s = Seq(Mutex::new(vec![down()]), Mutex::new(0));
        let e = probe_at_startup(&s, 4, Duration::ZERO)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("refusing to start"), "{e}");
        assert_eq!(*s.1.lock().unwrap(), 4);
    }

    #[tokio::test]
    async fn the_watcher_returns_only_once_the_enclave_is_in_log_mode() {
        let s = Seq(
            Mutex::new(vec![
                Ok(Probe::Absent),
                down(),
                Ok(head(false)),
                Ok(head(true)),
            ]),
            Mutex::new(0),
        );
        tokio::time::timeout(
            Duration::from_secs(5),
            watch_for_log_mode(&s, Duration::ZERO),
        )
        .await
        .unwrap();
        assert_eq!(*s.1.lock().unwrap(), 4);
        let off = Seq(Mutex::new(vec![Ok(head(false))]), Mutex::new(0));
        assert!(tokio::time::timeout(
            Duration::from_millis(50),
            watch_for_log_mode(&off, Duration::from_millis(1))
        )
        .await
        .is_err());
    }

    #[test]
    fn other_members_excludes_this_node() {
        let (a, b, me) = (PeerId::random(), PeerId::random(), PeerId::random());
        assert_eq!(other_members(&[a, me, b], &me), vec![a, b]);
    }

    use crate::log_client::rc;
    use crate::log_follower::FollowerCfg;
    use crate::log_store::{encode_record, LogRecord, LogStore};

    /// An enclave at seq 0 that answers every apply with `code` (0 = applied, no share).
    struct OneApply {
        code: i64,
        seq: Mutex<u64>,
    }

    #[async_trait]
    impl Enclave for OneApply {
        async fn head(&self) -> Result<Head, LogError> {
            let seq = *self.seq.lock().unwrap();
            Ok(Head {
                seq,
                t_batch: 0,
                chain_hash: [seq as u8; 32],
                term: 0,
                fenced: false,
                on: true,
            })
        }
        async fn view(&self) -> Result<crate::log_client::View, LogError> {
            let seq = *self.seq.lock().unwrap();
            Ok(crate::log_client::View {
                seq,
                chain_hash: [seq as u8; 32],
                digest: [seq as u8; 32],
            })
        }
        async fn apply(&self, _: &ApplyInput<'_>) -> Result<crate::log_client::Applied, LogError> {
            if self.code == 0 {
                *self.seq.lock().unwrap() += 1;
                Ok(crate::log_client::Applied {
                    share: vec![],
                    view: None,
                })
            } else {
                Err(LogError::Enclave(crate::log_client::LogOutcome::from_rc(
                    self.code,
                )))
            }
        }
        async fn check_applied(
            &self,
            _: u64,
            _: u64,
            _: &[u8; 32],
            _: &[u8; 32],
            _: &[u8],
            _: bool,
        ) -> Result<(), LogError> {
            Err(LogError::Enclave(crate::log_client::LogOutcome::from_rc(
                rc::BAD_SIG,
            )))
        }
    }

    /// Every peer serves records 1..=3; publishes are recorded.
    #[derive(Default)]
    struct Serves(Mutex<Vec<crate::log_wire::LogGossip>>);

    #[async_trait]
    impl Net for Serves {
        async fn fetch(
            &self,
            kind: FetchKind,
            seq: u64,
            _: PeerId,
        ) -> anyhow::Result<Option<Vec<u8>>> {
            if kind != FetchKind::Record || !(1..=3).contains(&seq) {
                return Ok(None);
            }
            Ok(Some(
                encode_record(&LogRecord {
                    seq,
                    chain_hash: [seq as u8; 32],
                    market_id: 0,
                    batch: vec![seq as u8],
                    quote_blob: vec![9; 40],
                    side_blobs: vec![],
                    sig_bundle: vec![7; 72],
                })
                .unwrap(),
            ))
        }
        async fn publish(&self, out: Outgoing) {
            self.0.lock().unwrap().push(out.gossip().clone());
        }
    }

    /// A rejoin double: not amnesic (the probe answers OK), unless `fork`.
    #[derive(Default)]
    struct NoRejoin {
        fork: bool,
        /// always short of reports: the enclave stays amnesic
        short: bool,
        probes: Mutex<u32>,
    }

    #[async_trait]
    impl crate::log_rejoin::RejoinEnclave for NoRejoin {
        async fn rejoin_challenge(&self) -> Result<[u8; 32], LogError> {
            Ok([1; 32])
        }
        async fn rejoin(&self, _: &[u8]) -> Result<(), LogError> {
            *self.probes.lock().unwrap() += 1;
            if self.fork {
                Err(LogError::Enclave(crate::log_client::LogOutcome::from_rc(
                    rc::REJOIN_FORK,
                )))
            } else if self.short {
                Err(LogError::Enclave(crate::log_client::LogOutcome::from_rc(
                    rc::REJOIN_SHORT,
                )))
            } else {
                Ok(())
            }
        }
    }

    /// A rejoin double whose amnesia the test switches (an enclave restarted under the host).
    #[derive(Default)]
    struct SwitchRejoin {
        amnesic: std::sync::atomic::AtomicBool,
    }

    #[async_trait]
    impl crate::log_rejoin::RejoinEnclave for SwitchRejoin {
        async fn rejoin_challenge(&self) -> Result<[u8; 32], LogError> {
            Ok([1; 32])
        }
        async fn rejoin(&self, _: &[u8]) -> Result<(), LogError> {
            if self.amnesic.load(std::sync::atomic::Ordering::SeqCst) {
                Err(LogError::Enclave(crate::log_client::LogOutcome::from_rc(
                    rc::REJOIN_SHORT,
                )))
            } else {
                Ok(())
            }
        }
    }

    /// Upgrade tooling: `log.amnesic` is the orchestrator's own knowledge. It starts true, turns
    /// false only after its probe saw the enclave answer "not amnesic", and turns true again within
    /// seconds of the enclave becoming amnesic while the node is quiesced (not at the 60 s recheck).
    #[tokio::test]
    async fn the_status_reports_amnesia_from_this_orchestrators_own_probes() {
        let me = PeerId::random();
        let members = vec![me, PeerId::random(), PeerId::random()];
        let d = tempfile::tempdir().unwrap();
        let f = Follower::new(
            FollowerCfg::default(),
            other_members(&members, &me),
            LogStore::open(d.path()).unwrap(),
        );
        let health = LogHealth::new("follow");
        let s0 = health.snapshot();
        assert!(s0.amnesic, "nothing is known before the first probe");
        assert_eq!(s0.amnesic_age_ms, u64::MAX);
        let (_tx, rx) = mpsc::channel(16);
        let e = OneApply {
            code: 0,
            seq: Mutex::new(0),
        };
        let net = Serves::default();
        let x: FixedXrpl = synced().into();
        let rj = SwitchRejoin::default();
        let quiesce: std::sync::Arc<crate::log_quiesce::Quiesce> = Default::default();
        let parts = LoopParts {
            enclave: &e,
            net: &net,
            xrpl: &x,
            health: &health,
            me,
            tick: Duration::from_millis(50),
            rejoin_enclave: &rj,
            rejoin_net: &net,
            peers: other_members(&members, &me),
            election: None,
            producer: None,
            xfer: None,
            proposals: None,
            proposal_drops: None,
            quiesce: quiesce.clone(),
            allowlist: None,
            trust: None,
        };
        let run = run_follower(
            f,
            ViewBook::new(me, members.clone(), 16),
            SyncGate::new(Default::default()),
            rx,
            parts,
        );
        tokio::pin!(run);
        let wait = |want: bool, within: Duration| {
            let health = &health;
            async move {
                let t0 = Instant::now();
                loop {
                    let s = health.snapshot();
                    if s.amnesic == want {
                        return (t0.elapsed(), s);
                    }
                    assert!(
                        t0.elapsed() < within,
                        "amnesic never became {want} within {within:?}: {s:?}"
                    );
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        };
        tokio::select! {
            _ = &mut run => panic!("the loop ended"),
            _ = async {
                // not amnesic: the first probe says so
                let (_, s) = wait(false, Duration::from_secs(5)).await;
                assert!(s.amnesic_age_ms < 5_000, "{s:?}");
                // quiesced, then the enclave restarts under the host: amnesic within seconds
                quiesce.apply(crate::log_quiesce::Op::Quiesce);
                rj.amnesic.store(true, std::sync::atomic::Ordering::SeqCst);
                let (took, _) = wait(true, Duration::from_secs(10)).await;
                assert!(took < Duration::from_secs(10), "{took:?}");
                // it rejoins: false again
                rj.amnesic.store(false, std::sync::atomic::Ordering::SeqCst);
                let (_, s) = wait(false, Duration::from_secs(10)).await;
                assert!(s.amnesic_age_ms < 10_000, "{s:?}");
            } => {}
        }
    }

    /// A restarted enclave that stays amnesic: its probe (`rejoin` with no challenge outstanding) is
    /// refused, and every rejoin over a fresh challenge is accepted (its target is never reached here).
    #[derive(Default)]
    struct StaysAmnesic {
        challenged: std::sync::atomic::AtomicBool,
        accepted: Mutex<Vec<Instant>>,
    }

    #[async_trait]
    impl crate::log_rejoin::RejoinEnclave for StaysAmnesic {
        async fn rejoin_challenge(&self) -> Result<[u8; 32], LogError> {
            self.challenged
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Ok([2; 32])
        }
        async fn rejoin(&self, _: &[u8]) -> Result<(), LogError> {
            if self
                .challenged
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                self.accepted.lock().unwrap().push(Instant::now());
                Ok(())
            } else {
                Err(LogError::Enclave(crate::log_client::LogOutcome::from_rc(
                    rc::AMNESIC,
                )))
            }
        }
    }

    /// LIVENESS (gen16): the loop keeps re-rejoining an enclave that stays amnesic after an accepted
    /// rejoin, a new rejoin at least every few seconds (the Rejoiner's `off_recheck`, 5 s), not only
    /// once. The enclave judges the batch at its top seq on the reports of its LATEST rejoin, so a batch
    /// that was live at the first rejoin is seen as promised only at a later one.
    #[tokio::test]
    async fn the_loop_re_rejoins_an_amnesic_member_periodically() {
        let me = PeerId::random();
        let members = vec![me, PeerId::random(), PeerId::random()];
        let d = tempfile::tempdir().unwrap();
        let f = Follower::new(
            FollowerCfg::default(),
            other_members(&members, &me),
            LogStore::open(d.path()).unwrap(),
        );
        let health = LogHealth::new("follow");
        let (_tx, rx) = mpsc::channel(16);
        let e = OneApply {
            code: 0,
            seq: Mutex::new(0),
        };
        let net = Serves::default();
        let x: FixedXrpl = synced().into();
        let rj = StaysAmnesic::default();
        let parts = LoopParts {
            enclave: &e,
            net: &net,
            xrpl: &x,
            health: &health,
            me,
            tick: Duration::from_millis(50),
            rejoin_enclave: &rj,
            rejoin_net: &net,
            peers: other_members(&members, &me),
            election: None,
            producer: None,
            xfer: None,
            proposals: None,
            proposal_drops: None,
            quiesce: Default::default(),
            allowlist: None,
            trust: None,
        };
        let run = run_follower(
            f,
            ViewBook::new(me, members.clone(), 16),
            SyncGate::new(Default::default()),
            rx,
            parts,
        );
        tokio::pin!(run);
        let bound = Duration::from_secs(6);
        let want = 3usize;
        let t0 = Instant::now();
        tokio::select! {
            _ = &mut run => panic!("the loop ended"),
            _ = async {
                loop {
                    if rj.accepted.lock().unwrap().len() >= want {
                        return;
                    }
                    assert!(
                        t0.elapsed() < Duration::from_secs(14),
                        "an amnesic member is not re-rejoined: {} accepted rejoin(s) in {:?}",
                        rj.accepted.lock().unwrap().len(),
                        t0.elapsed()
                    );
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            } => {}
        }
        let at = rj.accepted.lock().unwrap().clone();
        assert!(
            at[0].saturating_duration_since(t0) < bound,
            "the first rejoin runs at start"
        );
        for w in at.windows(2) {
            let gap = w[1].saturating_duration_since(w[0]);
            assert!(
                gap <= bound,
                "re-rejoined within {bound:?} while amnesic: a gap of {gap:?}"
            );
        }
        assert!(health.snapshot().amnesic, "still amnesic");
    }

    /// A restarted enclave whose probe (`rejoin` with no challenge outstanding) is refused until a
    /// rejoin over a fresh challenge is accepted. With `clears` that accepted rejoin ends the amnesia at
    /// once (its target is the head it already holds: every later probe answers OK); without it the
    /// enclave stays amnesic (its target is never reached here).
    #[derive(Default)]
    struct Latch {
        clears: bool,
        challenged: std::sync::atomic::AtomicBool,
        cleared: std::sync::atomic::AtomicBool,
        accepted: Mutex<Vec<Instant>>,
        /// probes refused after the first accepted rejoin (the follow round's gate asks them)
        refused_after: std::sync::atomic::AtomicU64,
    }

    #[async_trait]
    impl crate::log_rejoin::RejoinEnclave for Latch {
        async fn rejoin_challenge(&self) -> Result<[u8; 32], LogError> {
            self.challenged
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Ok([3; 32])
        }
        async fn rejoin(&self, _: &[u8]) -> Result<(), LogError> {
            use std::sync::atomic::Ordering::SeqCst;
            if self.cleared.load(SeqCst) {
                return Ok(());
            }
            if self.challenged.swap(false, SeqCst) {
                self.accepted.lock().unwrap().push(Instant::now());
                if self.clears {
                    self.cleared.store(true, SeqCst);
                }
                return Ok(());
            }
            if !self.accepted.lock().unwrap().is_empty() {
                self.refused_after.fetch_add(1, SeqCst);
            }
            Err(LogError::Enclave(crate::log_client::LogOutcome::from_rc(
                rc::AMNESIC,
            )))
        }
    }

    /// The follow loop over `rj` (one member of three, XRPL in sync, nothing to apply past seq 0).
    fn latch_loop<'a>(
        rj: &'a Latch,
        health: &'a LogHealth,
        e: &'a OneApply,
        net: &'a Serves,
        x: &'a FixedXrpl,
        d: &tempfile::TempDir,
    ) -> impl std::future::Future<Output = ()> + 'a {
        let me = PeerId::random();
        let members = vec![me, PeerId::random(), PeerId::random()];
        let f = Follower::new(
            FollowerCfg::default(),
            other_members(&members, &me),
            LogStore::open(d.path()).unwrap(),
        );
        let (tx, rx) = mpsc::channel(16);
        let parts = LoopParts {
            enclave: e,
            net,
            xrpl: x,
            health,
            me,
            tick: Duration::from_millis(50),
            rejoin_enclave: rj,
            rejoin_net: net,
            peers: other_members(&members, &me),
            election: None,
            producer: None,
            xfer: None,
            proposals: None,
            proposal_drops: None,
            quiesce: Default::default(),
            allowlist: None,
            trust: None,
        };
        let run = run_follower(
            f,
            ViewBook::new(me, members, 16),
            SyncGate::new(Default::default()),
            rx,
            parts,
        );
        async move {
            let _keep = tx;
            run.await
        }
    }

    /// #189: a rejoin round that ends Accepted while its rejoin ended the amnesia at once records
    /// "amnesic" (an accepted round is still catching up, as far as the round knows). The follow round's
    /// local probe sees the enclave out of amnesia right after, and the status shows that at once, not
    /// at the next rejoin round (`off_recheck`, 5 s later).
    #[tokio::test]
    async fn the_status_leaves_amnesia_right_after_an_accepted_round_that_ended_it() {
        let d = tempfile::tempdir().unwrap();
        let health = LogHealth::new("follow");
        let e = OneApply {
            code: 0,
            seq: Mutex::new(0),
        };
        let net = Serves::default();
        let x: FixedXrpl = synced().into();
        let rj = Latch {
            clears: true,
            ..Latch::default()
        };
        let run = latch_loop(&rj, &health, &e, &net, &x, &d);
        tokio::pin!(run);
        let bound = Duration::from_secs(2);
        assert!(bound < crate::log_rejoin::Rejoiner::new(Instant::now()).off_recheck);
        tokio::select! {
            _ = &mut run => panic!("the loop ended"),
            _ = async {
                let t0 = Instant::now();
                let at = loop {
                    if let Some(t) = rj.accepted.lock().unwrap().first().copied() {
                        break t;
                    }
                    assert!(t0.elapsed() < Duration::from_secs(5), "no rejoin was accepted");
                    tokio::time::sleep(Duration::from_millis(5)).await;
                };
                loop {
                    let s = health.snapshot();
                    if !s.amnesic {
                        assert!(s.amnesic_age_ms < 5_000, "{s:?}");
                        break;
                    }
                    assert!(
                        at.elapsed() < bound,
                        "the status still says amnesic {:?} after the accepted round that ended the amnesia: {s:?}",
                        at.elapsed()
                    );
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                assert_eq!(rj.accepted.lock().unwrap().len(), 1, "one rejoin round so far");
            } => {}
        }
    }

    /// #189, the conservative direction: while the enclave stays amnesic after an accepted rejoin (its
    /// target not reached), the follow round's probe keeps seeing it amnesic and the status never says
    /// otherwise, at any moment it is read.
    #[tokio::test]
    async fn the_status_never_leaves_amnesia_while_the_enclave_is_amnesic() {
        let d = tempfile::tempdir().unwrap();
        let health = LogHealth::new("follow");
        let e = OneApply {
            code: 0,
            seq: Mutex::new(0),
        };
        let net = Serves::default();
        let x: FixedXrpl = synced().into();
        let rj = Latch::default();
        let run = latch_loop(&rj, &health, &e, &net, &x, &d);
        tokio::pin!(run);
        tokio::select! {
            _ = &mut run => panic!("the loop ended"),
            _ = async {
                let t0 = Instant::now();
                let mut reads = 0u64;
                while t0.elapsed() < Duration::from_secs(3) {
                    let s = health.snapshot();
                    assert!(s.amnesic, "the status left amnesia while the enclave is amnesic: {s:?}");
                    reads += 1;
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                assert!(reads > 100, "{reads} reads");
            } => {}
        }
        assert!(
            !rj.accepted.lock().unwrap().is_empty(),
            "a rejoin was accepted"
        );
        assert!(
            rj.refused_after.load(std::sync::atomic::Ordering::SeqCst) >= 5,
            "the follow rounds probed the enclave after the accepted rejoin"
        );
        assert!(health.snapshot().amnesic);
    }

    /// #189: a follower (`me`, of `me`, `a`, `b`) whose enclave NACKed the batches in `nacked`, and its
    /// view compare; `feed` adds reports and returns the view alarms raised.
    struct ViewRig {
        me: PeerId,
        a: PeerId,
        b: PeerId,
        f: Follower,
        views: ViewBook,
        health: LogHealth,
        _d: tempfile::TempDir,
    }

    impl ViewRig {
        fn new(nacked: &[(u64, [u8; 32])]) -> Self {
            let (me, a, b) = (PeerId::random(), PeerId::random(), PeerId::random());
            let d = tempfile::tempdir().unwrap();
            let f = Follower::new(
                FollowerCfg::default(),
                vec![a, b],
                LogStore::open(d.path()).unwrap(),
            );
            for (seq, chain) in nacked {
                f.witness_book().note_nacked(*seq, *chain);
            }
            Self {
                me,
                a,
                b,
                f,
                views: ViewBook::new(me, vec![me, a, b], 64),
                health: LogHealth::new("follow"),
                _d: d,
            }
        }

        /// `who` reports batch `chain` at `seq` (the state digest follows the batch).
        fn feed(&mut self, who: PeerId, seq: u64, chain: [u8; 32]) -> Vec<String> {
            let r = ViewReport {
                seq,
                chain_hash: chain,
                digest: chain,
            };
            let ev = self.views.add(who, r, 10);
            on_view_events(&mut self.f, &self.views, &self.health, ev);
            self.f
                .take_alarms()
                .iter()
                .map(|a| format!("{a:?}"))
                .filter(|a| a.starts_with("View"))
                .collect()
        }
    }

    const RETIRED: [u8; 32] = [0xAA; 32];
    const CERTIFIED: [u8; 32] = [0xC0; 32];

    /// #189: after a member retires its uncertified batch at a seq (this node's enclave NACKed it), the
    /// reports around it raise no view alarm: the peer that still reports the retired batch (odd), the
    /// same peer reporting the certified batch once reinstalled (two views), and a three-way split whose
    /// third view is the retired batch. These alarms never halt anything; the commit hold is unchanged.
    #[test]
    fn no_view_alarm_for_the_batch_a_retire_resolved() {
        let mut r = ViewRig::new(&[(5, RETIRED), (6, [0xAB; 32])]);
        let (me, a, b) = (r.me, r.a, r.b);
        // seq 5: `a` holds the batch it retires, the others the certified one
        assert_eq!(r.feed(a, 5, RETIRED), Vec::<String>::new());
        assert_eq!(r.feed(me, 5, CERTIFIED), Vec::<String>::new());
        assert_eq!(
            r.feed(b, 5, CERTIFIED),
            Vec::<String>::new(),
            "a peer odd only by the retired batch raises no alarm"
        );
        // `a` retired it and was reinstalled: it reports the certified batch at 5
        assert_eq!(
            r.feed(a, 5, CERTIFIED),
            Vec::<String>::new(),
            "a peer that moved off the retired batch raises no alarm"
        );
        // seq 6: three views, one of them the retired batch there
        assert_eq!(r.feed(a, 6, [0xAB; 32]), Vec::<String>::new());
        assert_eq!(r.feed(b, 6, [0xB0; 32]), Vec::<String>::new());
        assert_eq!(
            r.feed(me, 6, [0xD0; 32]),
            Vec::<String>::new(),
            "a split made by the retired batch raises no alarm"
        );
        assert_eq!(r.f.halted(), None);
    }

    /// #189, the negative side: the quieting is that batch at that seq only. A peer reporting two
    /// views at another seq, a peer that moved ONTO the retired batch from another one, a peer odd by
    /// another batch at the retired seq, a split with no retired report, and the retired chain hash at
    /// another seq all still alarm.
    #[test]
    fn a_view_difference_beside_a_retired_batch_still_alarms() {
        let mut r = ViewRig::new(&[(5, RETIRED), (7, RETIRED), (8, RETIRED)]);
        let (me, a, b) = (r.me, r.a, r.b);
        let eq = |p: PeerId, seq: u64| {
            format!("ViewEquivocation {{ seq: {seq}, peer: PeerId(\"{p}\") }}")
        };
        let odd =
            |p: PeerId, seq: u64| format!("ViewPeerOdd {{ seq: {seq}, peer: PeerId(\"{p}\") }}");
        // another seq: two views from `a`
        assert!(r.feed(a, 4, [0x41; 32]).is_empty());
        assert_eq!(
            r.feed(a, 4, [0x42; 32]),
            vec![eq(a, 4)],
            "a genuine equivocation at another seq alarms"
        );
        // the retired seq, another batch: `b` reported the certified batch first, then the retired one
        assert!(r.feed(b, 5, CERTIFIED).is_empty());
        assert_eq!(
            r.feed(b, 5, RETIRED),
            vec![eq(b, 5)],
            "a peer that moved onto the retired batch alarms"
        );
        // the retired seq 7, a peer odd by another batch
        assert!(r.feed(a, 7, [0x71; 32]).is_empty());
        assert!(r.feed(me, 7, CERTIFIED).is_empty());
        assert_eq!(
            r.feed(b, 7, CERTIFIED),
            vec![odd(a, 7)],
            "a peer odd by another batch at the retired seq alarms"
        );
        // the retired seq 8, a split with no retired report
        assert!(r.feed(a, 8, [0x81; 32]).is_empty());
        assert!(r.feed(b, 8, [0x82; 32]).is_empty());
        assert_eq!(
            r.feed(me, 8, [0x83; 32]),
            vec!["ViewSplit { seq: 8 }".to_string()],
            "a split with no retired report alarms"
        );
        // the retired chain hash at another seq (9) is not the retired batch
        assert!(r.feed(a, 9, RETIRED).is_empty());
        assert_eq!(
            r.feed(a, 9, CERTIFIED),
            vec![eq(a, 9)],
            "the retired chain hash at another seq alarms"
        );
    }

    #[async_trait]
    impl crate::log_rejoin::RejoinNet for Serves {
        async fn head_report(&self, _: PeerId, _: [u8; 32]) -> anyhow::Result<Option<Vec<u8>>> {
            Ok(None)
        }
    }

    /// The local XRPL node: a fixed answer, after `delay` (a slow node).
    struct FixedXrpl(ServerInfo, Duration);

    impl From<ServerInfo> for FixedXrpl {
        fn from(s: ServerInfo) -> Self {
            Self(s, Duration::ZERO)
        }
    }

    #[async_trait]
    impl XrplSource for FixedXrpl {
        async fn server_info(&self) -> Result<ServerInfo> {
            tokio::time::sleep(self.1).await;
            Ok(self.0.clone())
        }
    }

    fn synced() -> ServerInfo {
        ServerInfo {
            server_state: "full".into(),
            peers: 10,
            validated_seq: 100,
            validated_age_s: 1,
        }
    }

    type Until = Box<dyn Fn(&LogStatus) -> bool>;

    /// Run the loop; for each stage send its messages, then wait until its condition holds.
    async fn run_stages(
        code: i64,
        tick: Duration,
        xrpl: ServerInfo,
        stages: Vec<(Vec<LogInbound>, Until)>,
        me: PeerId,
        members: Vec<PeerId>,
    ) -> (LogStatus, Vec<crate::log_wire::LogGossip>) {
        run_stages_with(Rj::Ok, None, code, tick, xrpl, stages, me, members).await
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Rj {
        Ok,
        Fork,
        Short,
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_stages_with(
        rejoin: Rj,
        election: Option<ElectionSetup>,
        code: i64,
        tick: Duration,
        xrpl: impl Into<FixedXrpl>,
        stages: Vec<(Vec<LogInbound>, Until)>,
        me: PeerId,
        members: Vec<PeerId>,
    ) -> (LogStatus, Vec<crate::log_wire::LogGossip>) {
        let d = tempfile::tempdir().unwrap();
        let others = other_members(&members, &me);
        let f = Follower::new(
            FollowerCfg::default(),
            others,
            LogStore::open(d.path()).unwrap(),
        );
        let health = std::sync::Arc::new(LogHealth::new("follow"));
        let (tx, rx) = mpsc::channel(16);
        let e = OneApply {
            code,
            seq: Mutex::new(0),
        };
        let net = std::sync::Arc::new(Serves::default());
        let x: FixedXrpl = xrpl.into();
        // the election task, as main wires it (its inbound sender kept alive for the test's length)
        let (_el_tx, el_rx) = mpsc::channel(16);
        let election = election.map(|setup| {
            let (link, task) = election_pair(setup, el_rx);
            tokio::spawn(run_election(task, net.clone(), health.clone()));
            link
        });
        let rj = NoRejoin {
            fork: rejoin == Rj::Fork,
            short: rejoin == Rj::Short,
            ..Default::default()
        };
        let parts = LoopParts {
            enclave: &e,
            net: &*net,
            xrpl: &x,
            health: &health,
            me,
            tick,
            rejoin_enclave: &rj,
            rejoin_net: &*net,
            peers: other_members(&members, &me),
            election,
            producer: None,
            xfer: None,
            proposals: None,
            proposal_drops: None,
            quiesce: Default::default(),
            allowlist: None,
            trust: None,
        };
        let run = run_follower(
            f,
            ViewBook::new(me, members, 16),
            SyncGate::new(Default::default()),
            rx,
            parts,
        );
        tokio::pin!(run);
        for (send, until) in stages {
            for m in send {
                tx.send(m).await.unwrap();
            }
            let deadline = tokio::time::sleep(Duration::from_secs(5));
            tokio::pin!(deadline);
            loop {
                tokio::select! {
                    _ = &mut run => panic!("the loop ended"),
                    _ = &mut deadline => panic!("never reached: {:?}", health.snapshot()),
                    _ = tokio::time::sleep(Duration::from_millis(5)) => {
                        if until(&health.snapshot()) {
                            break;
                        }
                    }
                }
            }
        }
        let published = net.0.lock().unwrap().clone();
        (health.snapshot(), published)
    }

    async fn run_until(
        code: i64,
        tick: Duration,
        done: impl Fn(&LogStatus) -> bool + 'static,
    ) -> LogStatus {
        let me = PeerId::random();
        run_stages(
            code,
            tick,
            synced(),
            vec![(vec![], Box::new(done))],
            me,
            vec![me, PeerId::random()],
        )
        .await
        .0
    }

    fn view_from(author: PeerId, seq: u64, d: u8) -> LogInbound {
        LogInbound {
            author,
            msg: Parsed::View(ViewReport {
                seq,
                chain_hash: [seq as u8; 32],
                digest: [d; 32],
            }),
        }
    }

    /// A member that receives the certified state (Xe: its install fails twice, then the enclave is at
    /// seq 3) and the members that serve it (Xn), for the O-c loop tests.
    mod xfer_fx {
        use super::*;
        use crate::log_client::{XferEvidence, XferExported, XferOpened};
        use crate::log_xfer::{XferEnclave, XferNet, XferReq, XferResponse};
        pub(super) struct Xe<'a> {
            pub(super) e: &'a OneApply,
            pub(super) installs: Mutex<u32>,
        }
        fn entry() -> Vec<u8> {
            let mut v = vec![2u8; 33];
            v.push(8);
            v.extend_from_slice(&[0x30; 8]);
            v
        }
        #[async_trait]
        impl XferEnclave for Xe<'_> {
            async fn head(&self) -> Result<Head, LogError> {
                self.e.head().await
            }
            async fn xfer_challenge(&self) -> Result<[u8; 32], LogError> {
                unreachable!("this node only receives")
            }
            async fn target_info(&self) -> Result<Vec<u8>, LogError> {
                unreachable!()
            }
            async fn xfer_export(
                &self,
                _: &[u8],
                _: &[u8],
                _: &XferEvidence,
                _: &[u8],
            ) -> Result<XferExported, LogError> {
                unreachable!()
            }
            async fn xfer_chunk(
                &self,
                _: &[u8; 32],
                _: u32,
            ) -> Result<(Vec<u8>, [u8; 16]), LogError> {
                unreachable!()
            }
            async fn xfer_open(
                &self,
                _: &[u8; 32],
                ti: Option<&[u8]>,
            ) -> Result<XferOpened, LogError> {
                assert!(ti.is_none(), "cross-machine parts: a quote");
                Ok(XferOpened {
                    eph_pub: vec![3u8; 33],
                    binding_sig: entry(),
                    evidence: XferEvidence::Quote(vec![4u8; 100]),
                })
            }
            async fn xfer_put(
                &self,
                _: &[u8],
                _: &[u8],
                _: u32,
                _: &[u8],
                _: &[u8; 16],
            ) -> Result<(), LogError> {
                Ok(())
            }
            async fn xfer_install(&self, _: &[u8]) -> Result<(), LogError> {
                let mut n = self.installs.lock().unwrap();
                *n += 1;
                if *n <= 2 {
                    // the first attempt fails at both members: the node stays halted and tries again
                    return Err(LogError::Enclave(crate::log_client::LogOutcome::Refused(
                        rc::XFER_CERT,
                    )));
                }
                *self.e.seq.lock().unwrap() = 3; // the enclave is at the installed head
                Ok(())
            }
        }
        pub(super) struct Xn;
        #[async_trait]
        impl XferNet for Xn {
            async fn xfer(&self, _: PeerId, req: XferReq) -> anyhow::Result<XferResponse> {
                let mut h = vec![0u8; crate::log_client::XFER_HEADER_LEN];
                h[32..40].copy_from_slice(&3u64.to_be_bytes());
                h[48..80].copy_from_slice(&[3u8; 32]);
                h[80..112].copy_from_slice(&[3u8; 32]);
                h[112..116].copy_from_slice(&1u32.to_be_bytes());
                Ok(Some(match req {
                    XferReq::Hello => crate::log_xfer::encode_hello(&crate::log_xfer::Hello {
                        challenge: [1u8; 32],
                        target_info: vec![0u8; 512],
                        head_seq: 3,
                    })?,
                    XferReq::Export { .. } => {
                        crate::log_xfer::encode_exported(&crate::log_xfer::Exported {
                            header: h,
                            header_sig: entry(),
                            cert: crate::log_store::Cert {
                                view: [3u8; 32],
                                bundle: vec![5u8; 80],
                            },
                        })?
                    }
                    XferReq::Chunk { .. } => crate::log_xfer::encode_chunk(&[1u8; 10], &[0u8; 16])?,
                }))
            }
        }
    }

    /// O-c in the loop: a node halted DIVERGED takes the certified state from a member (through the real
    /// recover flow over fakes), stores the installed head's record from the peers, and leaves the halt.
    /// A first transfer that fails leaves it halted with an XferFailed alarm until the next attempt.
    #[tokio::test]
    async fn a_diverged_node_repairs_itself_by_a_state_transfer() {
        use xfer_fx::{Xe, Xn};
        let me = PeerId::random();
        let members = vec![me, PeerId::random(), PeerId::random()];
        let d = tempfile::tempdir().unwrap();
        let store_dir = d.path().join("store"); // the moved-aside store lands beside it, inside the tempdir
        let f = Follower::new(
            FollowerCfg::default(),
            other_members(&members, &me),
            LogStore::open(&store_dir).unwrap(),
        );
        let health = std::sync::Arc::new(LogHealth::new("follow"));
        let (_tx, rx) = mpsc::channel(16);
        let e = OneApply {
            code: rc::DIVERGED,
            seq: Mutex::new(0),
        };
        let xe = Xe {
            e: &e,
            installs: Mutex::new(0),
        };
        let net = Serves::default();
        // #197: the local XRPL node answers 40 times slower than a tick, so the tick that stores the
        // installed record almost always runs before the follow round reads the enclave's new head (as on
        // a 1 s production tick, where the transfer ends between ticks). The status must show the new
        // head with the reinstall.
        let x = FixedXrpl(synced(), Duration::from_millis(200));
        let rj = NoRejoin::default();
        let parts = LoopParts {
            enclave: &e,
            net: &net,
            xrpl: &x,
            health: &health,
            me,
            tick: Duration::from_millis(5),
            rejoin_enclave: &rj,
            rejoin_net: &net,
            peers: other_members(&members, &me),
            election: None,
            producer: None,
            xfer: Some(XferParts {
                enclave: &xe,
                net: &Xn,
                same_platform: false,
                backoff: Duration::from_millis(20),
                retry: Duration::from_millis(20),
            }),
            proposals: None,
            proposal_drops: None,
            quiesce: Default::default(),
            allowlist: None,
            trust: None,
        };
        let run = run_follower(
            f,
            ViewBook::new(me, members, 16),
            SyncGate::new(Default::default()),
            rx,
            parts,
        );
        tokio::pin!(run);
        let deadline = tokio::time::sleep(Duration::from_secs(5));
        tokio::pin!(deadline);
        let mut saw_halt = false;
        let s = loop {
            tokio::select! {
                _ = &mut run => panic!("the loop ended"),
                _ = &mut deadline => panic!("never repaired: {:?}", health.snapshot()),
                _ = tokio::time::sleep(Duration::from_millis(5)) => {
                    let s = health.snapshot();
                    saw_halt |= s.halted == Some(rc::DIVERGED);
                    if s.recent_alarms.iter().any(|a| a.starts_with("Reinstalled")) && s.halted.is_none() {
                        break s;
                    }
                }
            }
        };
        assert!(saw_halt, "it was halted DIVERGED first");
        assert!(
            s.recent_alarms.iter().any(|a| a.starts_with("XferFailed")),
            "{:?}",
            s.recent_alarms
        );
        assert_eq!((s.stored_seq, s.enclave_seq), (Some(3), 3));
        assert_eq!(*xe.installs.lock().unwrap(), 3);
        let aside: Vec<_> = std::fs::read_dir(d.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".replaced-at-3-"))
            .collect();
        assert_eq!(aside.len(), 1, "the old store was moved aside, not deleted");
        let st = LogStore::open(&store_dir).unwrap();
        assert_eq!((st.first_seq(), st.last_seq()), (Some(3), Some(3)));
        assert!(st.get_cert(3).unwrap().is_some());
    }

    /// #197: a node repaired by a state transfer does not stand for election on what it knew before the
    /// transfer. Between storing the installed record (the halt is lifted) and its first amnesia probe
    /// after it, the election input says not eligible. The probe after the install never answers here,
    /// so the loop stops right there and the input it last pushed is the one checked.
    #[tokio::test]
    async fn a_reinstalled_node_does_not_stand_before_it_is_probed_again() {
        use xfer_fx::{Xe, Xn};
        /// Not amnesic before the install; the first probe after it never answers.
        struct HangsAfterInstall<'a> {
            e: &'a OneApply,
            before: Mutex<u32>,
            reached: std::sync::atomic::AtomicBool,
        }
        #[async_trait]
        impl crate::log_rejoin::RejoinEnclave for HangsAfterInstall<'_> {
            async fn rejoin_challenge(&self) -> Result<[u8; 32], LogError> {
                Ok([1; 32])
            }
            async fn rejoin(&self, _: &[u8]) -> Result<(), LogError> {
                if *self.e.seq.lock().unwrap() == 3 {
                    self.reached
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                    std::future::pending::<()>().await;
                }
                *self.before.lock().unwrap() += 1;
                Ok(())
            }
        }
        let me = PeerId::random();
        let members = vec![me, PeerId::random(), PeerId::random()];
        let d = tempfile::tempdir().unwrap();
        let f = Follower::new(
            FollowerCfg::default(),
            other_members(&members, &me),
            LogStore::open(&d.path().join("store")).unwrap(),
        );
        let health = std::sync::Arc::new(LogHealth::new("follow"));
        let (_tx, rx) = mpsc::channel(16);
        let e = OneApply {
            code: rc::DIVERGED,
            seq: Mutex::new(0),
        };
        let xe = Xe {
            e: &e,
            installs: Mutex::new(0),
        };
        let net = Serves::default();
        // as in the test above: the installed record is stored at a tick, before a follow round
        let x = FixedXrpl(synced(), Duration::from_millis(200));
        let rj = HangsAfterInstall {
            e: &e,
            before: Mutex::new(0),
            reached: Default::default(),
        };
        let (it, ir) = tokio::sync::watch::channel(ElectInputs::default());
        let (ct, _cr) = mpsc::channel(16);
        let (_lt, lr) = tokio::sync::watch::channel(Leadership::default());
        let parts = LoopParts {
            enclave: &e,
            net: &net,
            xrpl: &x,
            health: &health,
            me,
            tick: Duration::from_millis(5),
            rejoin_enclave: &rj,
            rejoin_net: &net,
            peers: other_members(&members, &me),
            election: Some(ElectionLink {
                inputs: it,
                ctrl: ct,
                leadership: lr,
            }),
            producer: None,
            xfer: Some(XferParts {
                enclave: &xe,
                net: &Xn,
                same_platform: false,
                backoff: Duration::from_millis(20),
                retry: Duration::from_millis(20),
            }),
            proposals: None,
            proposal_drops: None,
            quiesce: Default::default(),
            allowlist: None,
            trust: None,
        };
        let run = run_follower(
            f,
            ViewBook::new(me, members, 16),
            SyncGate::new(Default::default()),
            rx,
            parts,
        );
        tokio::pin!(run);
        let deadline = tokio::time::sleep(Duration::from_secs(5));
        tokio::pin!(deadline);
        // every election input seen while polling: (head seq, eligible)
        let mut seen: Vec<(Option<u64>, bool)> = Vec::new();
        let mut saw_halt = false;
        loop {
            tokio::select! {
                _ = &mut run => panic!("the loop ended"),
                _ = &mut deadline => panic!("never reached the probe after the install: {:?} {seen:?}", health.snapshot()),
                _ = tokio::time::sleep(Duration::from_millis(5)) => {
                    let i = ir.borrow().clone();
                    let v = (i.head.as_ref().map(|h| h.seq), i.eligible);
                    if seen.last() != Some(&v) {
                        seen.push(v);
                    }
                    saw_halt |= health.snapshot().halted == Some(rc::DIVERGED);
                    if rj.reached.load(std::sync::atomic::Ordering::SeqCst) {
                        break;
                    }
                }
            }
        }
        // the loop waits on the probe: what it pushed last stays
        let s = health.snapshot();
        assert!(saw_halt, "it was halted DIVERGED first");
        assert!(
            s.recent_alarms.iter().any(|a| a.starts_with("Reinstalled")) && s.halted.is_none(),
            "{s:?}"
        );
        // before the install a probe said "not amnesic" and the node was in sync: the standing this
        // node had before the transfer, which must not carry over it
        assert!(*rj.before.lock().unwrap() > 0);
        let i = ir.borrow().clone();
        assert!(
            !i.eligible,
            "a reinstalled node stood before its amnesia probe: {i:?}, seen {seen:?}"
        );
    }

    #[tokio::test]
    async fn the_loop_catches_up_and_reports_its_position() {
        // One tick (the first fires at once; the next is an hour away): catching up must not wait for ticks.
        let s = run_until(0, Duration::from_secs(3600), |s| s.stored_seq == Some(3)).await;
        assert_eq!((s.enclave_seq, s.halted, s.diverged), (3, None, false));
    }

    #[tokio::test]
    async fn s1_a_rejoin_fork_proof_halts_before_anything_is_applied() {
        let me = PeerId::random();
        let (s, published) = run_stages_with(
            Rj::Fork,
            None,
            0,
            Duration::from_secs(3600),
            synced(),
            vec![(vec![], Box::new(|s: &LogStatus| s.halted.is_some()))],
            me,
            vec![me, PeerId::random(), PeerId::random()],
        )
        .await;
        assert_eq!(s.halted, Some(rc::REJOIN_FORK));
        assert!(
            s.recent_alarms.iter().any(|a| a == "RejoinFork"),
            "{:?}",
            s.recent_alarms
        );
        assert_eq!(s.stored_seq, None, "nothing applied after the fork proof");
        assert!(published.is_empty());
    }

    /// 10d-1b in the loop: once in log mode, in XRPL sync and not amnesic, an unanswered node stands for
    /// election (a pre-vote over its enclave head) and shows it; it never becomes leader alone.
    #[tokio::test]
    async fn the_loop_runs_the_election_once_eligible() {
        let me = PeerId::random();
        let members = vec![me, PeerId::random(), PeerId::random()];
        let d = tempfile::tempdir().unwrap();
        let mut cfg = crate::log_election::ElectionCfg::new(me, members.clone(), 0);
        cfg.timeout = Duration::from_millis(300);
        cfg.jitter = Duration::ZERO;
        let setup: ElectionSetup = (
            cfg,
            Box::new(crate::log_election::FileTermStore::new(
                d.path().join("t.term"),
            )),
        );
        let (s, published) = run_stages_with(
            Rj::Ok,
            Some(setup),
            0,
            Duration::from_millis(50),
            synced(),
            vec![(
                vec![],
                Box::new(|s: &LogStatus| {
                    s.election
                        .as_ref()
                        .is_some_and(|e| e.role == crate::log_election::Role::PreCandidate)
                }),
            )],
            me,
            members,
        )
        .await;
        let e = s.election.unwrap();
        assert_eq!((e.term, e.leader), (0, None), "a pre-vote raises no term");
        assert!(published.iter().any(|g| matches!(
            g,
            crate::log_wire::LogGossip::ElectVote {
                prevote: true,
                term: 1,
                ..
            }
        )));
    }

    /// A halted node (fork proof) and an amnesic one (rejoin short of reports) never stand either; the
    /// same wait with a healthy node stands (the_loop_runs_the_election_once_eligible).
    #[tokio::test]
    async fn halted_or_amnesic_nodes_never_stand_for_election() {
        // (rejoin, apply code): a fork proof; a rejoin short of reports; a halt from the APPLY path
        // (DIVERGED) while the rejoin itself is fine — so the halt alone must keep it from standing
        for (mode, code) in [(Rj::Fork, 0), (Rj::Short, 0), (Rj::Ok, rc::DIVERGED)] {
            let me = PeerId::random();
            let members = vec![me, PeerId::random(), PeerId::random()];
            let d = tempfile::tempdir().unwrap();
            let mut cfg = crate::log_election::ElectionCfg::new(me, members.clone(), 0);
            cfg.timeout = Duration::from_millis(100);
            cfg.jitter = Duration::ZERO;
            let setup: ElectionSetup = (
                cfg,
                Box::new(crate::log_election::FileTermStore::new(
                    d.path().join("t.term"),
                )),
            );
            let t0 = Instant::now();
            let (s, published) = run_stages_with(
                mode,
                Some(setup),
                code,
                Duration::from_millis(50),
                synced(),
                vec![(
                    vec![],
                    Box::new(move |s: &LogStatus| {
                        t0.elapsed() > Duration::from_millis(700)
                            && s.election.is_some()
                            && (code == 0 || s.halted.is_some())
                    }),
                )],
                me,
                members,
            )
            .await;
            assert_eq!(
                s.election.unwrap().role,
                crate::log_election::Role::Follower,
                "{}",
                match (mode, code) {
                    (Rj::Fork, _) => "fork",
                    (Rj::Short, _) => "amnesic",
                    _ => "halted by apply",
                }
            );
            assert!(!published
                .iter()
                .any(|g| matches!(g, crate::log_wire::LogGossip::ElectVote { .. })));
        }
    }

    /// A slow XRPL node does not slow the election: the sync check runs beside the loop, so the election
    /// keeps its own cadence (here: re-standing every 300 ms) while each check takes 1.5 s.
    #[tokio::test]
    async fn a_slow_xrpl_node_does_not_block_the_election() {
        let me = PeerId::random();
        let members = vec![me, PeerId::random(), PeerId::random()];
        let d = tempfile::tempdir().unwrap();
        let mut cfg = crate::log_election::ElectionCfg::new(me, members.clone(), 0);
        cfg.timeout = Duration::from_millis(300);
        cfg.jitter = Duration::ZERO;
        let setup: ElectionSetup = (
            cfg,
            Box::new(crate::log_election::FileTermStore::new(
                d.path().join("t.term"),
            )),
        );
        let t0 = Instant::now();
        let (_, published) = run_stages_with(
            Rj::Ok,
            Some(setup),
            0,
            Duration::from_millis(50),
            FixedXrpl(synced(), Duration::from_millis(1500)),
            vec![(
                vec![],
                Box::new(move |_: &LogStatus| t0.elapsed() > Duration::from_millis(4000)),
            )],
            me,
            members,
        )
        .await;
        let votes = published
            .iter()
            .filter(|g| matches!(g, crate::log_wire::LogGossip::ElectVote { .. }))
            .count();
        // in sync from ~1.5 s, then a pre-vote every ~300 ms: about 8 by 4 s; a loop blocked by each
        // 1.5 s check would manage at most one per check (2)
        assert!(
            votes >= 5,
            "{votes} pre-votes: the election waited on the XRPL check"
        );
    }

    #[tokio::test]
    async fn an_out_of_sync_node_never_stands_for_election() {
        let me = PeerId::random();
        let members = vec![me, PeerId::random(), PeerId::random()];
        let d = tempfile::tempdir().unwrap();
        let mut cfg = crate::log_election::ElectionCfg::new(me, members.clone(), 0);
        cfg.timeout = Duration::from_millis(100);
        cfg.jitter = Duration::ZERO;
        let setup: ElectionSetup = (
            cfg,
            Box::new(crate::log_election::FileTermStore::new(
                d.path().join("t.term"),
            )),
        );
        let mut lagging = synced();
        lagging.server_state = "connected".into();
        let t0 = Instant::now();
        let (s, published) = run_stages_with(
            Rj::Ok,
            Some(setup),
            0,
            Duration::from_millis(50),
            lagging,
            vec![(
                vec![],
                // well past several election timeouts
                Box::new(move |s: &LogStatus| {
                    t0.elapsed() > Duration::from_millis(700) && s.election.is_some()
                }),
            )],
            me,
            members,
        )
        .await;
        assert_eq!(
            s.election.unwrap().role,
            crate::log_election::Role::Follower
        );
        assert!(!published
            .iter()
            .any(|g| matches!(g, crate::log_wire::LogGossip::ElectVote { .. })));
    }

    #[tokio::test]
    async fn after_each_applied_seq_this_node_publishes_its_view() {
        let me = PeerId::random();
        let (_, published) = run_stages(
            0,
            Duration::from_secs(3600),
            synced(),
            vec![(vec![], Box::new(|s: &LogStatus| s.stored_seq == Some(3)))],
            me,
            vec![me, PeerId::random(), PeerId::random()],
        )
        .await;
        let views: Vec<_> = published
            .iter()
            .filter_map(|g| match g {
                crate::log_wire::LogGossip::View { seq, digest, .. } => {
                    Some((*seq, digest.clone()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            views,
            (1..=3)
                .map(|q| (q, hex::encode([q as u8; 32])))
                .collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn an_out_of_sync_xrpl_node_applies_nothing() {
        let me = PeerId::random();
        let behind = ServerInfo {
            server_state: "tracking".into(),
            ..synced()
        };
        let (s, _) = run_stages(
            0,
            Duration::from_millis(5),
            behind,
            vec![(
                vec![],
                Box::new(|s: &LogStatus| s.last_step.contains("not in sync")),
            )],
            me,
            vec![me, PeerId::random()],
        )
        .await;
        assert_eq!(s.stored_seq, None);
        assert!(
            matches!(&s.sync.verdict, Some(SyncVerdict::Wait { reason }) if reason.contains("tracking"))
        );
    }

    #[tokio::test]
    async fn this_node_in_the_view_minority_halts_as_diverged() {
        let (me, a, b) = (PeerId::random(), PeerId::random(), PeerId::random());
        // This node's view at seq 1 has digest [1; 32]; both peers report [9; 32].
        let (s, _) = run_stages(
            0,
            Duration::from_secs(3600),
            synced(),
            vec![
                (vec![], Box::new(|s: &LogStatus| s.stored_seq == Some(3))),
                (
                    vec![view_from(a, 1, 9), view_from(b, 1, 9)],
                    Box::new(|s: &LogStatus| s.halted.is_some()),
                ),
            ],
            me,
            vec![me, a, b],
        )
        .await;
        assert!(s.diverged);
        assert!(
            s.recent_alarms.iter().any(|a| a.contains("ViewMinority")),
            "{:?}",
            s.recent_alarms
        );
    }

    #[tokio::test]
    async fn an_odd_peer_is_an_alarm_and_this_node_continues() {
        let (me, a, b) = (PeerId::random(), PeerId::random(), PeerId::random());
        let (s, _) = run_stages(
            0,
            Duration::from_secs(3600),
            synced(),
            vec![
                (vec![], Box::new(|s: &LogStatus| s.stored_seq == Some(3))),
                (
                    vec![view_from(a, 1, 1), view_from(b, 1, 9)],
                    Box::new(|s: &LogStatus| {
                        s.recent_alarms.iter().any(|x| x.contains("ViewPeerOdd"))
                    }),
                ),
            ],
            me,
            vec![me, a, b],
        )
        .await;
        assert_eq!((s.halted, s.diverged, s.view_hold), (None, false, false));
    }

    #[tokio::test]
    async fn every_member_agreeing_is_recorded() {
        let (me, a, b) = (PeerId::random(), PeerId::random(), PeerId::random());
        let (s, _) = run_stages(
            0,
            Duration::from_secs(3600),
            synced(),
            vec![
                (vec![], Box::new(|s: &LogStatus| s.stored_seq == Some(3))),
                (
                    vec![view_from(a, 2, 2), view_from(b, 2, 2)],
                    Box::new(|s: &LogStatus| s.view_agreed_seq == Some(2)),
                ),
            ],
            me,
            vec![me, a, b],
        )
        .await;
        assert!(s.recent_alarms.is_empty());
    }

    #[tokio::test]
    async fn a_disagreement_without_a_majority_sets_the_hold() {
        let (me, a, b) = (PeerId::random(), PeerId::random(), PeerId::random());
        let (s, _) = run_stages(
            0,
            Duration::from_secs(3600),
            synced(),
            vec![
                (vec![], Box::new(|s: &LogStatus| s.stored_seq == Some(3))),
                (
                    vec![view_from(a, 3, 7)],
                    Box::new(|s: &LogStatus| s.view_hold),
                ),
            ],
            me,
            vec![me, a, b],
        )
        .await;
        assert_eq!((s.halted, s.view_hold), (None, true));
    }

    #[tokio::test]
    async fn a_diverged_node_reports_diverged_and_its_alarm() {
        let s = run_until(rc::DIVERGED, Duration::from_millis(5), |s| {
            s.halted.is_some()
        })
        .await;
        assert!(s.diverged);
        assert_eq!(s.halted, Some(rc::DIVERGED));
        assert_eq!(s.alarms_total, 1);
        assert!(s.recent_alarms[0].contains("Halted"));
    }

    #[tokio::test]
    async fn a_fenced_halt_is_halted_but_not_diverged() {
        let s = run_until(rc::FENCED, Duration::from_millis(5), |s| s.halted.is_some()).await;
        assert_eq!((s.halted, s.diverged), (Some(rc::FENCED), false));
    }

    // ---- follower catch-up liveness: a slow enclave, a node many batches behind ----

    const CATCH_TERM: u64 = 7;

    fn catch_rec(seq: u64) -> LogRecord {
        let mut batch = vec![0u8; 108];
        batch[2] = seq as u8;
        batch[100..108].copy_from_slice(&CATCH_TERM.to_be_bytes());
        LogRecord {
            seq,
            chain_hash: [seq as u8; 32],
            market_id: 0,
            batch,
            quote_blob: vec![9; 40],
            side_blobs: vec![],
            sig_bundle: vec![7; 72],
        }
    }

    /// A slow enclave at seq 0. `stale`: a batch applies only with a certificate (the node is far
    /// behind). Every apply takes `apply_delay`, every single-share check `share_delay`. A single share
    /// equal to `bad` fails its check; quorum checks pass and their bundles are recorded.
    #[derive(Default)]
    struct Slow {
        seq: Mutex<u64>,
        stale: bool,
        apply_delay: Duration,
        share_delay: Duration,
        bad: Option<Vec<u8>>,
        builder_polls: Mutex<u64>,
        quorum_bundles: Mutex<Vec<Vec<u8>>>,
    }

    #[async_trait]
    impl Enclave for Slow {
        async fn head(&self) -> Result<Head, LogError> {
            let seq = *self.seq.lock().unwrap();
            Ok(Head {
                seq,
                t_batch: 0,
                chain_hash: [seq as u8; 32],
                term: 0,
                fenced: false,
                on: true,
            })
        }
        async fn view(&self) -> Result<crate::log_client::View, LogError> {
            let seq = *self.seq.lock().unwrap();
            Ok(crate::log_client::View {
                seq,
                chain_hash: [seq as u8; 32],
                digest: [seq as u8; 32],
            })
        }
        async fn builder_open(&self) -> Result<bool, LogError> {
            // polled only by the tick branch: the count shows the tick ran
            *self.builder_polls.lock().unwrap() += 1;
            Ok(false)
        }
        async fn apply(&self, i: &ApplyInput<'_>) -> Result<crate::log_client::Applied, LogError> {
            tokio::time::sleep(self.apply_delay).await;
            if self.stale && i.cert_bundle.is_empty() {
                return Err(LogError::Enclave(crate::log_client::LogOutcome::from_rc(
                    rc::STALE,
                )));
            }
            *self.seq.lock().unwrap() += 1;
            Ok(crate::log_client::Applied {
                share: vec![],
                view: None,
            })
        }
        async fn check_applied(
            &self,
            _: u64,
            _: u64,
            _: &[u8; 32],
            _: &[u8; 32],
            b: &[u8],
            quorum: bool,
        ) -> Result<(), LogError> {
            if quorum {
                self.quorum_bundles.lock().unwrap().push(b.to_vec());
                return Ok(());
            }
            tokio::time::sleep(self.share_delay).await;
            if self.bad.as_deref() == Some(b) {
                return Err(LogError::Enclave(crate::log_client::LogOutcome::from_rc(
                    rc::BAD_SIG,
                )));
            }
            Ok(())
        }
    }

    /// Every peer serves records 1..=n and, when `certs`, their certificates.
    struct CatchNet {
        records: HashMap<u64, Vec<u8>>,
        certs: HashMap<u64, Vec<u8>>,
    }

    use std::collections::HashMap;

    impl CatchNet {
        fn new(n: u64, certs: bool) -> Self {
            let d = tempfile::tempdir().unwrap();
            let mut st = LogStore::open(d.path()).unwrap();
            let mut records = HashMap::new();
            let mut cs = HashMap::new();
            for q in 1..=n {
                st.put(&catch_rec(q)).unwrap();
                records.insert(q, encode_record(&catch_rec(q)).unwrap());
                if certs {
                    st.put_cert(
                        q,
                        &crate::log_store::Cert {
                            view: [q as u8; 32],
                            bundle: vec![0xc1; 40],
                        },
                    )
                    .unwrap();
                    cs.insert(
                        q,
                        std::fs::read(d.path().join(format!("{q:020}.cert"))).unwrap(),
                    );
                }
            }
            Self { records, certs: cs }
        }
    }

    #[async_trait]
    impl Net for CatchNet {
        async fn fetch(
            &self,
            kind: FetchKind,
            seq: u64,
            _: PeerId,
        ) -> anyhow::Result<Option<Vec<u8>>> {
            Ok(match kind {
                FetchKind::Record => self.records.get(&seq).cloned(),
                FetchKind::Cert => self.certs.get(&seq).cloned(),
            })
        }
        async fn publish(&self, _: Outgoing) {}
    }

    #[async_trait]
    impl crate::log_rejoin::RejoinNet for CatchNet {
        async fn head_report(&self, _: PeerId, _: [u8; 32]) -> anyhow::Result<Option<Vec<u8>>> {
            Ok(None)
        }
    }

    /// Run the loop over `e` and `net`; `script` sees every status (every 2 ms) with the inbound sender
    /// and returns true once the test is done.
    async fn run_slow(
        e: &Slow,
        net: &CatchNet,
        members: &[PeerId],
        cfg: FollowerCfg,
        tick: Duration,
        mut script: impl FnMut(&LogStatus, &mpsc::Sender<LogInbound>) -> bool,
    ) -> LogStatus {
        let me = members[0];
        let d = tempfile::tempdir().unwrap();
        let f = Follower::new(
            cfg,
            other_members(members, &me),
            LogStore::open(d.path()).unwrap(),
        );
        let health = LogHealth::new("follow");
        let (tx, rx) = mpsc::channel(16);
        let x: FixedXrpl = synced().into();
        let rj = NoRejoin::default();
        let parts = LoopParts {
            enclave: e,
            net,
            xrpl: &x,
            health: &health,
            me,
            tick,
            rejoin_enclave: &rj,
            rejoin_net: net,
            peers: other_members(members, &me),
            election: None,
            producer: None,
            xfer: None,
            proposals: None,
            proposal_drops: None,
            quiesce: Default::default(),
            allowlist: None,
            trust: None,
        };
        let run = run_follower(
            f,
            ViewBook::new(me, members.to_vec(), 16),
            SyncGate::new(Default::default()),
            rx,
            parts,
        );
        tokio::pin!(run);
        let deadline = tokio::time::sleep(Duration::from_secs(20));
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                _ = &mut run => panic!("the loop ended"),
                _ = &mut deadline => panic!("never done: {:?}", health.snapshot()),
                _ = tokio::time::sleep(Duration::from_millis(2)) => {
                    let s = health.snapshot();
                    if script(&s, &tx) {
                        return s;
                    }
                }
            }
        }
    }

    fn announce_at(author: PeerId, seq: u64) -> LogInbound {
        LogInbound {
            author,
            msg: Parsed::Announce(crate::log_wire::Announce {
                seq,
                chain_hash: [0; 32],
                record_len: 0,
                record_sha256: [0; 32],
            }),
        }
    }

    /// Fix 1 + fix 2 in the loop: a node N batches behind, every batch STALE (applied only with a fetched
    /// certificate), a slow enclave, the certificate sweep effectively off. While it catches up, the tick
    /// branch runs, a peer message is handled, and final_seq advances through the catch-up seqs.
    #[tokio::test]
    async fn a_node_far_behind_with_a_slow_enclave_still_ticks_hears_and_finalises() {
        const N: u64 = 25;
        let members = [PeerId::random(), PeerId::random(), PeerId::random()];
        let e = Slow {
            stale: true,
            apply_delay: Duration::from_millis(20),
            ..Default::default()
        };
        let net = CatchNet::new(N, true);
        let cfg = FollowerCfg {
            // the sweep never fetches here: a final seq can only come from the catch-up applies
            cert_sweep: Duration::from_secs(3600),
            ..FollowerCfg::default()
        };
        let (mut sent, mut polls_at_2) = (false, None::<u64>);
        let (mut ticked_behind, mut heard_behind, mut final_behind) = (false, false, false);
        let s = run_slow(
            &e,
            &net,
            &members,
            cfg,
            Duration::from_millis(5),
            |s, tx| {
                let behind = s.stored_seq.is_some_and(|q| (2..N).contains(&q));
                if behind {
                    let polls = *e.builder_polls.lock().unwrap();
                    let base = *polls_at_2.get_or_insert(polls);
                    ticked_behind |= polls > base;
                    heard_behind |= s.max_seen_seq.is_some_and(|m| m >= 200);
                    final_behind |= s.final_seq.is_some_and(|f| f >= 1);
                    if !sent {
                        tx.try_send(announce_at(members[1], 200)).unwrap();
                        sent = true;
                    }
                }
                s.stored_seq == Some(N)
            },
        )
        .await;
        assert!(ticked_behind, "the tick branch never ran while catching up");
        assert!(heard_behind, "a peer message waited for the whole catch-up");
        assert!(final_behind, "final_seq did not move while catching up");
        assert_eq!((s.enclave_seq, s.final_seq, s.halted), (N, Some(N), None));
    }

    /// F2 in the loop: a held proposal that no batch carries leaves this member's book once its
    /// certified log moved `SEQ_TTL` batches on (the tick applies the rule to `final_seq`), with no
    /// message from anyone.
    #[tokio::test]
    async fn a_proposal_no_batch_carries_leaves_the_book_as_the_certified_log_moves_on() {
        const N: u64 = 2 * crate::log_propose::SEQ_TTL + 4;
        let members = [PeerId::random(), PeerId::random(), PeerId::random()];
        let e = Slow {
            stale: true,
            apply_delay: Duration::from_millis(15),
            ..Default::default()
        };
        let net = CatchNet::new(N, true);
        let cfg = FollowerCfg {
            cert_sweep: Duration::from_secs(3600),
            ..FollowerCfg::default()
        };
        let blob = crate::log_propose::encode_allowlist(
            &crate::log_propose::AllowlistOp {
                op: 1,
                mrenclave: [0x4d; 32],
                escrow: [0xe5; 20],
                proposed_epoch: 1,
                prev_allowlist_hash: [0x6a; 32],
            },
            b"QUORUMOK",
            b"R",
            &[b'D'; 64],
        )
        .unwrap();
        let (mut sent, mut seen_held) = (false, false);
        let s = run_slow(
            &e,
            &net,
            &members,
            cfg,
            Duration::from_millis(5),
            |s, tx| {
                if !sent {
                    tx.try_send(LogInbound {
                        author: members[1],
                        msg: Parsed::Propose {
                            kind: crate::log_propose::TYPE_ALLOWLIST,
                            blob: blob.clone(),
                        },
                    })
                    .unwrap();
                    sent = true;
                }
                seen_held |= s.proposals_held == 1;
                seen_held && s.final_seq == Some(N) && s.proposals_held == 0
            },
        )
        .await;
        assert!(seen_held, "the gossiped proposal was never held");
        assert_eq!((s.final_seq, s.proposals_held), (Some(N), 0));
    }

    /// Fix 3 in the loop: a slow per-share check does not hold the inbound branch, and a share whose check
    /// fails is never counted: the certificate is made of checked shares only.
    #[tokio::test]
    async fn a_slow_share_check_does_not_hold_inbound_and_no_unchecked_share_is_counted() {
        let members = [
            PeerId::random(),
            PeerId::random(),
            PeerId::random(),
            PeerId::random(),
        ];
        let mk = |k: u8| {
            let mut v = vec![0x02];
            v.extend([k; 32]);
            v.push(8);
            v.extend([0x30; 8]);
            let (pubkey, der) = crate::log_wire::parse_sig_entry(&v).unwrap();
            crate::log_wire::Share {
                seq: 1,
                term: CATCH_TERM,
                chain_hash: [1; 32],
                view: [1; 32],
                pubkey,
                der,
            }
        };
        let one = |s: &crate::log_wire::Share| {
            crate::quorum_bundle::build(&[(s.pubkey.to_vec(), s.der.clone())])
        };
        let (bad, b, c) = (mk(0xa1), mk(0xb1), mk(0xc1));
        let e = Slow {
            share_delay: Duration::from_millis(150),
            bad: Some(one(&bad)),
            ..Default::default()
        };
        let net = CatchNet::new(1, false);
        let cfg = FollowerCfg {
            cert_sweep: Duration::from_secs(3600),
            ..FollowerCfg::default()
        };
        let (mut sent, mut heard_before_final) = (false, false);
        let s = run_slow(
            &e,
            &net,
            &members,
            cfg,
            Duration::from_secs(3600),
            |s, tx| {
                if s.stored_seq == Some(1) && !sent {
                    for (author, sh) in [(members[1], &bad), (members[2], &b), (members[3], &c)] {
                        tx.try_send(LogInbound {
                            author,
                            msg: Parsed::Applied(sh.clone()),
                        })
                        .unwrap();
                    }
                    tx.try_send(announce_at(members[1], 200)).unwrap();
                    sent = true;
                }
                if s.max_seen_seq.is_some_and(|m| m >= 200) && s.final_seq.is_none() {
                    heard_before_final = true;
                }
                s.final_seq == Some(1)
            },
        )
        .await;
        assert!(
            heard_before_final,
            "the announcement waited behind the share checks"
        );
        assert_eq!(s.final_seq, Some(1));
        let (pb, pc) = (b.pubkey.to_vec(), c.pubkey.to_vec());
        let quorum = e.quorum_bundles.lock().unwrap().clone();
        assert!(!quorum.is_empty());
        for q in quorum {
            let bc = crate::quorum_bundle::build(&[
                (pb.clone(), b.der.clone()),
                (pc.clone(), c.der.clone()),
            ]);
            let cb = crate::quorum_bundle::build(&[
                (pc.clone(), c.der.clone()),
                (pb.clone(), b.der.clone()),
            ]);
            assert!(
                q == bc || q == cb,
                "a certificate counted a share that failed its check"
            );
        }
        assert!(
            s.recent_alarms.iter().any(|a| a.starts_with("BadShare")),
            "{:?}",
            s.recent_alarms
        );
    }
}

#[cfg(test)]
mod producer_loop_tests {
    //! 10d-1c: the producer inside the log loop — replies after the store (Q3), the wedge (Q-P5), stale
    //! term (Δ3), the stalled clock (S3b), and not-the-leader (D6).
    use super::*;
    use crate::log_client::{rc, Committed};
    use crate::log_follower::FollowerCfg;
    use crate::log_producer::{Mirror, Pending, ProducerEnclave, Reply, Req};
    use std::sync::{Arc, Mutex};
    use tokio::sync::{oneshot, watch};

    struct Synced;
    #[async_trait]
    impl XrplSource for Synced {
        async fn server_info(&self) -> Result<ServerInfo> {
            Ok(ServerInfo {
                server_state: "full".into(),
                peers: 10,
                validated_seq: 100,
                validated_age_s: 1,
            })
        }
    }

    const NOW: u64 = 800_000_000;

    /// E2: (begin, entry, blob)
    type E2Add = (u32, Vec<u8>, Vec<u8>);

    #[derive(Default)]
    struct PF {
        begin_rc: Option<i64>,
        commit_rc: Option<i64>,
        clock: u64,
        head: Mutex<(u64, u64)>, // (seq, term)
        began: Mutex<u32>,
        /// E1: every MANIFESTS add (blob length), and the answers to give, in order (None = accept)
        e1_adds: Mutex<Vec<usize>>,
        e1_answers: Mutex<std::collections::VecDeque<Option<i64>>>,
        /// the member signature entry commit returns (None = a well-formed one)
        sig_entry: Option<Vec<u8>>,
        /// the leader's own APPLIED share commit returns (None = none)
        own_share: Option<Vec<u8>>,
        /// the batch commit returns (None = a short one, without a header term)
        batch: Option<Vec<u8>>,
        /// G5: every add as (the begin it belongs to, entry type), and the answers to give to set-change
        /// entries (12/13), in order (None = accept)
        adds: Mutex<Vec<(u32, u8)>>,
        gov_answers: Mutex<std::collections::VecDeque<Option<i64>>>,
        /// E2: every UNL_POLICY add as (begin, entry, blob)
        e2_adds: Mutex<Vec<E2Add>>,
        /// E4: every DEPOSIT add as (begin, blob), and the answers to give, in order (None = accept)
        dep_adds: Mutex<Vec<(u32, Vec<u8>)>>,
        dep_answers: Mutex<std::collections::VecDeque<Option<i64>>>,
        /// E6: every WITHDRAW_SETTLE add as (kind, blob), and the answers to give (None = accept)
        wds_adds: Mutex<Vec<(u8, Vec<u8>)>>,
        wds_answers: Mutex<std::collections::VecDeque<Option<i64>>>,
    }

    /// `[pk33 | u8 len | DER]`, as the enclave's commit returns it
    fn sig_entry() -> Vec<u8> {
        let mut v = vec![0x02];
        v.extend([0x11; 32]);
        v.push(70);
        v.extend([0x30; 70]);
        v
    }

    fn e(c: i64) -> LogError {
        LogError::Enclave(crate::log_client::LogOutcome::from_rc(c))
    }

    #[async_trait]
    impl ProducerEnclave for PF {
        async fn book(&self) -> Result<Mirror> {
            Ok(Mirror::default())
        }
        async fn begin(&self, _: &[u8], _: u32, _: u64) -> Result<(), LogError> {
            *self.began.lock().unwrap() += 1;
            self.begin_rc.map_or(Ok(()), |c| Err(e(c)))
        }
        async fn add(&self, entry: &[u8], blob: &[u8]) -> Result<(), LogError> {
            let began = *self.began.lock().unwrap();
            self.adds.lock().unwrap().push((began, entry[0]));
            if entry[0] == crate::log_propose::TYPE_MEMBERSHIP_EPOCH
                || entry[0] == crate::log_propose::TYPE_ALLOWLIST
            {
                if let Some(Some(c)) = self.gov_answers.lock().unwrap().pop_front() {
                    return Err(e(c));
                }
            }
            if entry[0] == crate::log_entry::TYPE_UNL_POLICY {
                self.e2_adds
                    .lock()
                    .unwrap()
                    .push((began, entry.to_vec(), blob.to_vec()));
            }
            if entry[0] == crate::log_entry::TYPE_DEPOSIT
                || entry[0] == crate::log_entry::TYPE_DEPOSIT_HISTORICAL
            {
                assert_eq!(
                    entry,
                    crate::log_entry::encode_deposit(blob),
                    "the entry names its blob"
                );
                self.dep_adds.lock().unwrap().push((began, blob.to_vec()));
                if let Some(Some(c)) = self.dep_answers.lock().unwrap().pop_front() {
                    return Err(e(c));
                }
            }
            if entry[0] == crate::log_entry::TYPE_WITHDRAW_SETTLE {
                assert_eq!(
                    entry,
                    crate::log_entry::encode_wd_settle(entry[5], blob).unwrap(),
                    "the entry names its blob"
                );
                self.wds_adds
                    .lock()
                    .unwrap()
                    .push((entry[5], blob.to_vec()));
                if let Some(Some(c)) = self.wds_answers.lock().unwrap().pop_front() {
                    return Err(e(c));
                }
            }
            if entry[0] == crate::log_entry::TYPE_MANIFESTS {
                self.e1_adds.lock().unwrap().push(blob.len());
                if let Some(Some(c)) = self.e1_answers.lock().unwrap().pop_front() {
                    return Err(e(c));
                }
            }
            Ok(())
        }
        async fn commit(&self) -> Result<Committed, LogError> {
            if let Some(c) = self.commit_rc {
                return Err(e(c));
            }
            self.head.lock().unwrap().0 += 1;
            Ok(Committed {
                batch: self.batch.clone().unwrap_or_else(|| vec![1, 2]),
                sig: self.sig_entry.clone().unwrap_or_else(sig_entry),
                cert: self.own_share.clone().unwrap_or_default(),
                view: [5; 32],
            })
        }
        async fn head(&self) -> Result<Head, LogError> {
            let (seq, term) = *self.head.lock().unwrap();
            Ok(Head {
                seq,
                t_batch: NOW,
                chain_hash: [seq as u8; 32],
                term,
                fenced: false,
                on: true,
            })
        }
        async fn position_size(&self, _: &str, _: u32) -> Result<Option<i64>> {
            Ok(None)
        }
        async fn attested_close_time(&self) -> Result<u64> {
            Ok(self.clock)
        }
        async fn fill_band_bp(&self) -> Result<i64> {
            Ok(200)
        }
    }

    struct M;
    #[async_trait]
    impl ManifestSource for M {
        async fn manifests(&self) -> Result<Vec<Vec<u8>>> {
            Ok(vec![vec![0x24; 100], vec![0x24; 101]])
        }
    }

    struct Q;
    #[async_trait]
    impl QuoteSource for Q {
        async fn quote(&self, _: u64) -> Result<(Vec<u8>, i64)> {
            Ok((vec![9; 40], 100_0000_0000))
        }
    }

    /// The follower's own enclave: head at 0, never asked to apply (nothing is served).
    struct Idle;
    #[async_trait]
    impl Enclave for Idle {
        async fn head(&self) -> Result<Head, LogError> {
            Ok(Head {
                seq: 0,
                t_batch: 0,
                chain_hash: [0; 32],
                term: 0,
                fenced: false,
                on: true,
            })
        }
        async fn view(&self) -> Result<crate::log_client::View, LogError> {
            Err(e(rc::NOT_YET))
        }
        async fn apply(&self, _: &ApplyInput<'_>) -> Result<crate::log_client::Applied, LogError> {
            panic!("nothing is served, so nothing is applied")
        }
        async fn check_applied(
            &self,
            _: u64,
            _: u64,
            _: &[u8; 32],
            _: &[u8; 32],
            _: &[u8],
            _: bool,
        ) -> Result<(), LogError> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct Quiet(Mutex<Vec<crate::log_wire::LogGossip>>);
    #[async_trait]
    impl Net for Quiet {
        async fn fetch(&self, _: FetchKind, _: u64, _: PeerId) -> anyhow::Result<Option<Vec<u8>>> {
            Ok(None)
        }
        async fn publish(&self, out: Outgoing) {
            self.0.lock().unwrap().push(out.gossip().clone());
        }
    }

    #[derive(Default)]
    struct NoRj;
    #[async_trait]
    impl crate::log_rejoin::RejoinEnclave for NoRj {
        async fn rejoin_challenge(&self) -> Result<[u8; 32], LogError> {
            Ok([1; 32])
        }
        async fn rejoin(&self, _: &[u8]) -> Result<(), LogError> {
            Ok(()) // not amnesic: with XRPL in sync, the node is eligible
        }
    }
    #[async_trait]
    impl crate::log_rejoin::RejoinNet for Quiet {
        async fn head_report(&self, _: PeerId, _: [u8; 32]) -> anyhow::Result<Option<Vec<u8>>> {
            Ok(None)
        }
    }

    fn place() -> Req {
        Req::Place(crate::log_entry::Place {
            order_id: 0,
            user_id: "rU".into(),
            side: 1,
            kind: 1,
            tif: 1,
            reduce_only: 0,
            target_position_id: 0,
            limit: 100_0000_0000,
            size: 1_0000_0000,
            leverage: 5_0000_0000,
            auth: crate::log_entry::OrderAuth {
                pubkey: [2; 33],
                sig: vec![0x30; 70],
                nonce: 1,
            },
            expiry: NOW,
        })
    }

    struct Rig {
        health: Arc<LogHealth>,
        net: Arc<Quiet>,
        queue: mpsc::Sender<Pending>,
        ctrl: mpsc::Receiver<ElectCtrl>,
        inputs: watch::Receiver<ElectInputs>,
        _lead: watch::Sender<Leadership>,
        _in: mpsc::Sender<LogInbound>,
        _dir: tempfile::TempDir,
        peers: Vec<PeerId>,
        /// G5: this node's admin-route end for set-change proposals
        propose: mpsc::Sender<crate::log_propose::Local>,
        /// E4: the deposit pool the scanner would fill
        deposits: crate::log_deposit::SharedPool,
        /// E6: the settle pool the withdrawal sweep would fill
        withdrawals: crate::log_withdraw::SharedSettlePool,
        /// upgrade tooling: the operator's quiesce flag
        quiesce: Arc<crate::log_quiesce::Quiesce>,
    }

    /// Run the loop with a producer over `pf`, as the producing leader of term 1 (or not).
    fn rig(pf: PF, producing: bool, store_from: Option<u64>) -> Rig {
        rig_e1(Box::leak(Box::new(pf)), producing, store_from, None)
    }

    fn rig_e1(
        pf: &'static PF,
        producing: bool,
        store_from: Option<u64>,
        e1_refresh: Option<Duration>,
    ) -> Rig {
        rig_opts(pf, producing, store_from, e1_refresh, true)
    }

    /// The two other members' APPLIED shares for every batch this node stores, as a healthy cluster
    /// sends them (O-a: the producer's next batch waits for the certificate they make).
    fn certifier(
        health: Arc<LogHealth>,
        inbound: mpsc::Sender<LogInbound>,
        dir: std::path::PathBuf,
        peers: Vec<PeerId>,
    ) {
        tokio::spawn(async move {
            let mut sent = 0u64;
            loop {
                tokio::time::sleep(Duration::from_millis(5)).await;
                let Some(top) = health.snapshot().stored_seq else {
                    continue;
                };
                while sent < top {
                    if !send_shares(&inbound, &dir, &peers, sent + 1).await {
                        break;
                    }
                    sent += 1;
                }
            }
        });
    }

    /// The other members' APPLIED shares for the stored batch `seq`. False if it is not stored (yet).
    async fn send_shares(
        inbound: &mpsc::Sender<LogInbound>,
        dir: &std::path::Path,
        peers: &[PeerId],
        seq: u64,
    ) -> bool {
        let Ok(bytes) = std::fs::read(dir.join(format!("{seq:020}.rec"))) else {
            return false;
        };
        let Ok(rec) = crate::log_store::decode_record(&bytes) else {
            return false;
        };
        for (i, author) in peers.iter().enumerate() {
            let mut pubkey = [0x02u8; 33];
            pubkey[1] = 0xa0 + i as u8;
            let share = crate::log_wire::Share {
                seq,
                term: crate::log_store::batch_term(&rec.batch).unwrap_or(1),
                chain_hash: rec.chain_hash,
                view: [5; 32],
                pubkey,
                der: vec![0x30; 70],
            };
            let m = LogInbound {
                author: *author,
                msg: crate::log_wire::Parsed::Applied(share),
            };
            if inbound.send(m).await.is_err() {
                return false;
            }
        }
        true
    }

    fn rig_opts(
        pf: &'static PF,
        producing: bool,
        store_from: Option<u64>,
        e1_refresh: Option<Duration>,
        peers_certify: bool,
    ) -> Rig {
        rig_full(pf, producing, store_from, e1_refresh, peers_certify, None)
    }

    /// E2's fakes: the trust section (None = unreadable), S, the signers the quorum reaches, and what
    /// was asked of them.
    struct E2F {
        section: Mutex<Option<crate::unl_e2::Section>>,
        s: u64,
        signers: Mutex<usize>,
        collected: Mutex<Vec<crate::log_entry::UnlPolicy>>,
        every: Duration,
        /// the owner-signed dial change slot the producer reads (k = 2 of throwaway roles)
        owner: crate::unl_e2::OwnerDialSlot,
    }

    fn e2f(s: u64, signers: usize, every: Duration) -> &'static E2F {
        Box::leak(Box::new(E2F {
            section: Mutex::new(Some(crate::unl_e2::Section {
                unl_epoch: 1,
                digest: [0xDD; 32],
                pinned_ledger_seq: 1_000,
                quorum_num: 5,
                quorum_den: 6,
                proven_ledger: 1_000,
            })),
            s,
            signers: Mutex::new(signers),
            collected: Mutex::new(vec![]),
            every,
            owner: Default::default(),
        }))
    }

    const E2_GEN: crate::mrenclave_governance::GovContext =
        crate::mrenclave_governance::GovContext {
            governing_mrenclave: [0x44; 32],
            membership_epoch_digest: [0x55; 32],
        };
    fn e2_role(i: u8) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[i; 32])
    }
    fn e2_authority() -> crate::gov_authority::GovAuthority {
        crate::gov_authority::GovAuthority::new(
            (1..=3)
                .map(|i| e2_role(i).verifying_key().to_bytes())
                .collect(),
            2,
        )
        .unwrap()
    }
    #[async_trait]
    impl crate::log_allowlist::GovContextSource for E2F {
        async fn context(&self) -> Result<crate::mrenclave_governance::GovContext> {
            Ok(E2_GEN)
        }
    }

    fn xclk_of(s: u64) -> Vec<u8> {
        let mut h = [0u8; crate::spv_proof::HEADER_LEN];
        h[..4].copy_from_slice(&(s as u32).to_be_bytes());
        crate::spv_proof::build_xclk_blob(&h, &[]).unwrap()
    }

    #[async_trait]
    impl LogTrustSource for E2F {
        async fn section(&self) -> Result<crate::unl_e2::Section> {
            self.section
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| anyhow::anyhow!("no read"))
        }
    }
    #[async_trait]
    impl XclkSource for E2F {
        async fn latest(&self) -> Result<(Vec<u8>, u64)> {
            Ok((xclk_of(self.s), self.s))
        }
    }
    #[async_trait]
    impl PolicyQuorum for E2F {
        async fn collect(&self, p: &crate::log_entry::UnlPolicy) -> Result<(Vec<u8>, usize)> {
            self.collected.lock().unwrap().push(p.clone());
            Ok((vec![0xB5; 9], *self.signers.lock().unwrap()))
        }
    }

    fn rig_full(
        pf: &'static PF,
        producing: bool,
        store_from: Option<u64>,
        e1_refresh: Option<Duration>,
        peers_certify: bool,
        e2: Option<&'static E2F>,
    ) -> Rig {
        let d = tempfile::tempdir().unwrap();
        let mut store = crate::log_store::LogStore::open(d.path()).unwrap();
        if let Some(n) = store_from {
            // a store that already holds 1..=n (the producer's next seq must follow it)
            for q in 1..=n {
                store
                    .put(&crate::log_store::LogRecord {
                        seq: q,
                        chain_hash: [q as u8; 32],
                        market_id: 0,
                        batch: vec![1],
                        quote_blob: vec![9; 40],
                        side_blobs: vec![],
                        sig_bundle: vec![7; 72],
                    })
                    .unwrap();
                if peers_certify {
                    let c = crate::log_store::Cert {
                        view: [5; 32],
                        bundle: vec![1],
                    };
                    store.put_cert(q, &c).unwrap();
                }
            }
        }
        let me = PeerId::random();
        let members = vec![me, PeerId::random(), PeerId::random()];
        let f = Follower::new(FollowerCfg::default(), other_members(&members, &me), store);
        let health = Arc::new(LogHealth::new("follow"));
        let net = Arc::new(Quiet::default());
        let (in_tx, in_rx) = mpsc::channel(16);
        let (q_tx, q_rx) = mpsc::channel(16);
        let (p_tx, p_rx) = mpsc::channel(16);
        let (it, ir) = watch::channel(ElectInputs::default());
        let (ct, cr) = mpsc::channel(16);
        let (lt, lr) = watch::channel(Leadership {
            term: 1,
            producing,
            leader: Some(me),
        });
        let link = ElectionLink {
            inputs: it,
            ctrl: ct,
            leadership: lr,
        };
        let others = other_members(&members, &me);
        if peers_certify {
            certifier(
                health.clone(),
                in_tx.clone(),
                d.path().to_path_buf(),
                others.clone(),
            );
        }
        let (h2, n2) = (health.clone(), net.clone());
        let deposits: crate::log_deposit::SharedPool = Default::default();
        let d2 = deposits.clone();
        let withdrawals: crate::log_withdraw::SharedSettlePool = Default::default();
        let w2 = withdrawals.clone();
        let quiesce: Arc<crate::log_quiesce::Quiesce> = Default::default();
        let q2 = quiesce.clone();
        tokio::spawn(async move {
            let x = Synced;
            let parts = LoopParts {
                enclave: &Idle,
                net: &*n2,
                xrpl: &x,
                health: &h2,
                me,
                tick: Duration::from_secs(3600),
                rejoin_enclave: &NoRj,
                rejoin_net: &*n2,
                peers: other_members(&members, &me),
                election: Some(link),
                producer: Some(ProducerParts {
                    enclave: pf,
                    quotes: &Q,
                    queue: q_rx,
                    market_id: 0,
                    busy: Duration::from_millis(20),
                    idle: Duration::from_secs(3600),
                    wall_ripple_secs: || NOW,
                    manifests: e1_refresh.map(|_| &M as &dyn ManifestSource),
                    e1_refresh: e1_refresh.unwrap_or(Duration::from_secs(60)),
                    deposits: Some(d2),
                    withdrawals: Some(w2),
                    e2: e2.map(|f| E2Parts {
                        trust: f,
                        proofs: f,
                        quorum: f,
                        min_signers: 2,
                        every: f.every,
                        owner: Some(OwnerParts {
                            slot: f.owner.clone(),
                            escrow: [0x33; 20],
                            context: f,
                            authority: e2_authority(),
                        }),
                    }),
                }),
                xfer: None,
                proposals: Some(p_rx),
                proposal_drops: None,
                quiesce: q2,
                allowlist: None,
                trust: None,
            };
            run_follower(
                f,
                ViewBook::new(me, members.clone(), 16),
                SyncGate::new(Default::default()),
                in_rx,
                parts,
            )
            .await;
        });
        Rig {
            health,
            net,
            queue: q_tx,
            ctrl: cr,
            inputs: ir,
            _lead: lt,
            _in: in_tx,
            _dir: d,
            peers: others,
            propose: p_tx,
            deposits,
            withdrawals,
            quiesce,
        }
    }

    /// Upgrade tooling: a quiesced leader begins nothing and answers its queue at once with the
    /// quiesce refusal; resumed, it produces again.
    #[tokio::test]
    async fn a_quiesced_producer_begins_no_batch_and_resumes() {
        let pf: &'static PF = Box::leak(Box::new(PF {
            clock: NOW,
            ..Default::default()
        }));
        let r = rig_e1(pf, true, None, None);
        r.quiesce.apply(crate::log_quiesce::Op::Quiesce);
        match ask(&r, place()).await {
            Reply::Failed(m) => assert!(m.contains("quiesced"), "{m}"),
            other => panic!("expected the quiesce refusal, got {other:?}"),
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(*pf.began.lock().unwrap(), 0, "no batch was begun");
        assert_eq!(r.health.snapshot().stored_seq, None);
        r.quiesce.apply(crate::log_quiesce::Op::Resume);
        assert!(matches!(
            ask(&r, place()).await,
            Reply::Committed { seq: 1, .. }
        ));
        assert_eq!(*pf.began.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn the_next_batch_waits_for_the_last_ones_certificate_then_goes() {
        // O-a: the other members' APPLIED shares do not arrive (cut off, or dropped)
        let (ev_tx, mut ev_rx) = tokio::sync::broadcast::channel(64);
        let r = rig_opts(
            leak(PF {
                clock: NOW,
                ..Default::default()
            }),
            true,
            None,
            None,
            false,
        );
        r.health.publish_events_to(ev_tx);
        assert!(
            matches!(
                ask(&r, place()).await,
                Reply::Committed {
                    order_id: 1,
                    seq: 1,
                    ..
                }
            ),
            "the first batch has none to wait for"
        );
        let (tx, mut rx) = oneshot::channel();
        r.queue
            .send(Pending {
                req: place(),
                reply: tx,
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(
            rx.try_recv().is_err(),
            "no second batch while batch 1 has no certificate"
        );
        let st = r.health.snapshot();
        assert_eq!(
            st.producer_waits_cert,
            Some(1),
            "the status says what the producer waits for"
        );
        assert_eq!(st.stored_seq, Some(1), "batch 2 was not built");
        assert_eq!(st.final_seq, None);
        // the shares arrive: batch 1 is certified, so batch 2 goes
        assert!(send_shares(&r._in, r._dir.path(), &r.peers, 1).await);
        let got = tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .expect("an answer")
            .unwrap();
        assert!(matches!(got, Reply::Committed { seq: 2, .. }), "{got:?}");
        tokio::time::sleep(Duration::from_millis(200)).await; // the status is refreshed on the next tick
        let st = r.health.snapshot();
        assert_eq!(st.final_seq, Some(1), "1 is final, 2 is stored");
        // F3: exactly one `final` event, for the advance to 1, however often the status was recorded
        let mut evs = vec![];
        while let Ok(e) = ev_rx.try_recv() {
            evs.push(serde_json::to_string(&e).unwrap());
        }
        assert_eq!(evs, vec![r#"{"type":"final","seq":1}"#.to_string()]);
        assert_eq!(
            st.producer_waits_cert,
            Some(2),
            "and the producer now waits for 2"
        );
    }

    #[tokio::test]
    async fn a_members_share_request_gets_this_nodes_own_share_again() {
        // F4: the leader signed APPLIED for its batch 1; a member that has no certificate asks for it
        let r = rig(
            PF {
                clock: NOW,
                own_share: Some(sig_entry()),
                batch: Some({
                    // the enclave's batch header: 108 bytes, the term at byte 100
                    let mut b = vec![0u8; 108];
                    b[100..108].copy_from_slice(&1u64.to_be_bytes());
                    b
                }),
                ..Default::default()
            },
            true,
            None,
        );
        assert!(matches!(
            ask(&r, place()).await,
            Reply::Committed { seq: 1, .. }
        ));
        let applied = |r: &Rig| {
            r.net
                .0
                .lock()
                .unwrap()
                .iter()
                .filter(|g| matches!(g, crate::log_wire::LogGossip::Applied { seq: 1, .. }))
                .cloned()
                .collect::<Vec<_>>()
        };
        assert_eq!(applied(&r).len(), 1, "published once when stored");
        for _ in 0..3 {
            r._in
                .send(LogInbound {
                    author: r.peers[0],
                    msg: crate::log_wire::Parsed::ShareRequest(1),
                })
                .await
                .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let got = applied(&r);
        assert_eq!(
            got.len(),
            2,
            "re-sent once, however often it is asked within a period"
        );
        assert_eq!(got[0], got[1], "the same share");
    }

    #[test]
    fn an_orphan_is_announced_once() {
        let d = tempfile::tempdir().unwrap();
        let mut f = Follower::new(
            crate::log_follower::FollowerCfg::default(),
            vec![],
            crate::log_store::LogStore::open(d.path()).unwrap(),
        );
        let h = LogHealth::new("follow");
        let (tx, mut rx) = tokio::sync::broadcast::channel(8);
        h.publish_events_to(tx);
        h.record(&mut f, None, None, false);
        assert!(rx.try_recv().is_err(), "nothing to say yet");
        f.set_orphaned((3, 7));
        h.record(&mut f, None, None, false);
        h.record(&mut f, None, None, false);
        let e = serde_json::to_string(&rx.try_recv().unwrap()).unwrap();
        assert_eq!(e, r#"{"type":"orphaned","seq":3,"term":7}"#);
        assert!(rx.try_recv().is_err(), "once");
        assert_eq!(h.snapshot().orphaned_seq, Some(3));
    }

    async fn ask(r: &Rig, req: Req) -> Reply {
        let (tx, rx) = oneshot::channel();
        r.queue.send(Pending { req, reply: tx }).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .expect("an answer")
            .unwrap()
    }

    async fn next_ctrl(r: &mut Rig) -> ElectCtrl {
        tokio::time::timeout(Duration::from_secs(5), r.ctrl.recv())
            .await
            .expect("a control message")
            .unwrap()
    }

    #[tokio::test]
    async fn the_reply_comes_only_after_the_record_is_stored_and_announced() {
        let r = rig(
            PF {
                clock: NOW,
                head: Mutex::new((0, 4)),
                ..Default::default()
            },
            true,
            None,
        );
        let got = ask(&r, place()).await;
        // F2: the reply names the batch exactly as it was stored: its term and its record's chain hash
        let stored = crate::log_store::decode_record(
            &std::fs::read(r._dir.path().join(format!("{:020}.rec", 1))).unwrap(),
        )
        .unwrap();
        assert_eq!(
            got,
            Reply::Committed {
                order_id: 1,
                seq: 1,
                term: 4,
                chain_hash: stored.chain_hash,
            }
        );
        // the announcement is made only from what the store returned (durable), and it was already
        // published when the reply arrived
        let ann = r
            .net
            .0
            .lock()
            .unwrap()
            .iter()
            .any(|g| matches!(g, crate::log_wire::LogGossip::Announce { seq: 1, .. }));
        assert!(
            ann,
            "the reply came before the record was stored and announced"
        );
        assert!(r.health.snapshot().halted.is_none());
    }

    #[tokio::test]
    async fn a_record_that_cannot_be_stored_gets_no_success_reply_and_stops_the_node() {
        // the store holds 1..=3 but the enclave commits seq 5: the store refuses the gap
        let pf = PF {
            clock: NOW,
            head: Mutex::new((4, 1)),
            ..Default::default()
        };
        let mut r = rig(pf, true, Some(3));
        assert!(matches!(ask(&r, place()).await, Reply::Failed(_)));
        assert_eq!(next_ctrl(&mut r).await, ElectCtrl::Resign);
        assert_eq!(r.health.snapshot().halted, Some(rc::PRODUCER_WEDGED));
    }

    #[tokio::test]
    async fn a_wedged_batch_halts_the_node_resigns_and_names_the_wedge() {
        let pf = PF {
            clock: NOW,
            commit_rc: Some(crate::log_producer::ord::WITHHELD),
            ..Default::default()
        };
        let mut r = rig(pf, true, None);
        assert!(matches!(ask(&r, place()).await, Reply::Failed(_)));
        assert_eq!(next_ctrl(&mut r).await, ElectCtrl::Resign);
        let s = r.health.snapshot();
        assert_eq!(s.halted, Some(rc::PRODUCER_WEDGED), "sticky stop");
        assert!(
            s.recent_alarms.iter().any(|a| a.contains("ProducerWedged")),
            "{:?}",
            s.recent_alarms
        );
        // the node no longer stands, and later requests are answered not-the-leader
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!r.inputs.borrow().eligible);
        assert_eq!(ask(&r, place()).await, Reply::NotLeader);
    }

    #[tokio::test]
    async fn a_stale_term_steps_down_and_answers_not_the_leader() {
        let pf = PF {
            clock: NOW,
            begin_rc: Some(rc::STALE_TERM),
            head: Mutex::new((0, 7)),
            ..Default::default()
        };
        let mut r = rig(pf, true, None);
        assert_eq!(ask(&r, place()).await, Reply::NotLeader);
        assert_eq!(next_ctrl(&mut r).await, ElectCtrl::StaleTerm(7));
        assert!(
            r.health.snapshot().halted.is_none(),
            "a stale term is not a fault"
        );
    }

    #[tokio::test]
    async fn a_healthy_node_is_eligible_in_this_rig() {
        // the control for the S3b test below: the same node with a live clock does stand
        let r = rig(
            PF {
                clock: NOW,
                ..Default::default()
            },
            false,
            None,
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !r.inputs.borrow().eligible {
            assert!(
                tokio::time::Instant::now() < deadline,
                "never eligible: {:?}",
                *r.inputs.borrow()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn a_stalled_attested_clock_begins_nothing_and_resigns_after_three_ticks() {
        let pf = PF {
            clock: NOW - S3B_MAX_CLOCK_AGE_SECS - 1,
            ..Default::default()
        };
        // not producing until the node is eligible (no race with the strikes), then made the leader
        let mut r = rig(pf, false, None);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !r.inputs.borrow().eligible {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the rig node never became eligible"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        r._lead.send_replace(Leadership {
            term: 1,
            producing: true,
            leader: None,
        });
        let (tx, _rx) = oneshot::channel();
        r.queue
            .send(Pending {
                req: place(),
                reply: tx,
            })
            .await
            .unwrap();
        assert_eq!(next_ctrl(&mut r).await, ElectCtrl::Resign);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !r.inputs.borrow().eligible,
            "it does not stand while it cannot begin"
        );
        assert!(
            r.health.snapshot().halted.is_none(),
            "a stalled clock is not a halt"
        );
    }

    /// The record carries a quorum BUNDLE (what the enclave's apply reads), spelled out byte for byte
    /// here: version 1 and count 1 (u32 LE each), then the commit's one entry unchanged.
    #[test]
    fn the_record_carries_the_commit_signature_as_a_quorum_bundle() {
        let e = sig_entry();
        let mut want = vec![1, 0, 0, 0, 1, 0, 0, 0];
        want.extend(&e);
        assert_eq!(record_sig_bundle(&e).unwrap(), want);
        assert!(
            record_sig_bundle(&e[..40]).is_err(),
            "a truncated entry is refused"
        );
    }

    #[tokio::test]
    async fn a_commit_whose_signature_does_not_parse_is_not_stored_and_stops_the_node() {
        let r = rig(
            PF {
                clock: NOW,
                sig_entry: Some(vec![7; 72]),
                ..Default::default()
            },
            true,
            None,
        );
        let got = ask(&r, place()).await;
        assert!(matches!(got, Reply::Failed(_)), "{got:?}");
        assert_eq!(
            r.health.snapshot().halted,
            Some(crate::log_client::rc::PRODUCER_WEDGED)
        );
    }

    fn leak(pf: PF) -> &'static PF {
        Box::leak(Box::new(pf))
    }

    #[tokio::test]
    async fn e1_is_carried_until_the_enclave_accepts_it_then_not_again() {
        let pf = leak(PF {
            clock: NOW,
            ..Default::default()
        });
        let r = rig_e1(pf, true, None, Some(Duration::from_secs(3600)));
        for _ in 0..3 {
            assert!(matches!(ask(&r, place()).await, Reply::Committed { .. }));
        }
        // the blob is [u16 len | manifest] x 2 = 2 + 100 + 2 + 101
        assert_eq!(
            *pf.e1_adds.lock().unwrap(),
            vec![205],
            "once, in the first batch"
        );
    }

    fn pool(r: &Rig, tx: u8, ledger: u32) {
        let o = r
            .deposits
            .lock()
            .unwrap()
            .offer([tx; 32], ledger, vec![tx; 10], Instant::now());
        assert_eq!(o, crate::log_deposit::Offered::New);
    }

    #[tokio::test]
    async fn pooled_deposits_lead_a_batch_by_themselves_once_each_in_ledger_order() {
        let pf = leak(PF {
            clock: NOW,
            ..Default::default()
        });
        let r = rig_e1(pf, true, None, None);
        pool(&r, 2, 20);
        pool(&r, 1, 10);
        // no order and no idle batch due: the pooled proofs alone cut a batch
        until("the deposits are carried", || {
            pf.dep_adds.lock().unwrap().len() == 2
        })
        .await;
        until("committed", || r.health.snapshot().stored_seq == Some(1)).await;
        let adds = pf.dep_adds.lock().unwrap().clone();
        assert_eq!(adds[0], (1, vec![1; 10]), "oldest ledger first");
        assert_eq!(adds[1], (1, vec![2; 10]));
        // more batches: nothing is proposed again
        for _ in 0..2 {
            assert!(matches!(ask(&r, place()).await, Reply::Committed { .. }));
        }
        assert_eq!(pf.dep_adds.lock().unwrap().len(), 2);
        assert_eq!(r.deposits.lock().unwrap().len(), 0);
        // the scanner re-scans the ledger: settled, not pooled again
        let o = r
            .deposits
            .lock()
            .unwrap()
            .offer([1; 32], 10, vec![1; 10], Instant::now());
        assert_eq!(o, crate::log_deposit::Offered::Settled);
    }

    #[tokio::test]
    async fn a_deposit_refused_for_now_waits_and_one_refused_for_good_is_dropped() {
        let pf = leak(PF {
            clock: NOW,
            ..Default::default()
        });
        pf.dep_answers
            .lock()
            .unwrap()
            .extend([Some(crate::log_deposit::rc::NOT_ARMED), Some(-1086)]);
        let r = rig_e1(pf, true, None, None);
        pool(&r, 1, 10);
        pool(&r, 2, 11);
        for _ in 0..3 {
            assert!(matches!(ask(&r, place()).await, Reply::Committed { .. }));
        }
        assert_eq!(
            pf.dep_adds.lock().unwrap().len(),
            2,
            "both tried once; the not-armed one waits RETRY_AFTER"
        );
        let mut p = r.deposits.lock().unwrap();
        assert_eq!(p.len(), 1, "the stale one is gone, the not-armed one kept");
        assert_eq!(
            p.offer([2; 32], 11, vec![2; 10], Instant::now()),
            crate::log_deposit::Offered::Settled
        );
        assert_eq!(
            p.offer([1; 32], 10, vec![1; 10], Instant::now()),
            crate::log_deposit::Offered::Known
        );
    }

    /// Upgrade tooling: the loop gossips this node's own kind-5 claim (false before its enclave was
    /// read: it never claims what it has not seen) and records the members' claims into the settle
    /// pool, from which the producer's gate reads them; a non-member's claim is not taken.
    #[tokio::test]
    async fn the_loop_gossips_its_kind5_claim_and_records_the_members_claims() {
        let r = rig(PF::default(), false, None);
        r.withdrawals.lock().unwrap().set_members(r.peers.clone());
        let deadline = Instant::now() + Duration::from_secs(10);
        // its own claim goes out at the first tick, and it is false: nothing was read yet
        loop {
            let caps: Vec<bool> = r
                .net
                .0
                .lock()
                .unwrap()
                .iter()
                .filter_map(|g| match g {
                    crate::log_wire::LogGossip::Caps {
                        wd_settle_kind5, ..
                    } => Some(*wd_settle_kind5),
                    _ => None,
                })
                .collect();
            if !caps.is_empty() {
                assert_eq!(caps, vec![false]);
                break;
            }
            assert!(
                Instant::now() < deadline,
                "no capability claim was gossiped"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let send = |author: PeerId, cap: bool| {
            let tx = r._in.clone();
            async move {
                tx.send(LogInbound {
                    author,
                    msg: crate::log_wire::Parsed::Caps {
                        wd_settle_kind5: cap,
                    },
                })
                .await
                .unwrap();
            }
        };
        let verified = || {
            r.withdrawals
                .lock()
                .unwrap()
                .members_verified(Instant::now())
        };
        send(PeerId::random(), true).await;
        send(r.peers[0], true).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            verified().unwrap_err().contains("has not reported"),
            "{:?}",
            verified()
        );
        send(r.peers[1], false).await;
        loop {
            match verified() {
                Err(e) if e.contains("cannot settle kind 5") => break,
                other => {
                    assert!(Instant::now() < deadline, "{other:?}");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        }
        send(r.peers[1], true).await;
        while verified().is_err() {
            assert!(Instant::now() < deadline, "{:?}", verified());
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// The kind-6 claim travels in its own message: the loop gossips it (false before its enclave
    /// was read) and records the members' kind-6 claims apart from their kind-5 ones, so members that
    /// only ever sent the kind-5 message (an orchestrator that predates kind 6) stay unverified for
    /// kind 6 while verified for kind 5.
    #[tokio::test]
    async fn the_loop_gossips_its_kind6_claim_and_records_the_members_kind6_claims_apart() {
        let r = rig(PF::default(), false, None);
        r.withdrawals.lock().unwrap().set_members(r.peers.clone());
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let caps6: Vec<bool> = r
                .net
                .0
                .lock()
                .unwrap()
                .iter()
                .filter_map(|g| match g {
                    crate::log_wire::LogGossip::CapsKind6 {
                        wd_settle_kind6, ..
                    } => Some(*wd_settle_kind6),
                    _ => None,
                })
                .collect();
            if !caps6.is_empty() {
                assert_eq!(caps6, vec![false]);
                break;
            }
            assert!(Instant::now() < deadline, "no kind-6 claim was gossiped");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let send = |author: PeerId, msg: crate::log_wire::Parsed| {
            let tx = r._in.clone();
            async move { tx.send(LogInbound { author, msg }).await.unwrap() }
        };
        let k5 = |c| crate::log_wire::Parsed::Caps { wd_settle_kind5: c };
        let k6 = |c| crate::log_wire::Parsed::CapsKind6 { wd_settle_kind6: c };
        // both members send only the kind-5 claim: verified for kind 5, not for kind 6
        for m in r.peers.clone() {
            send(m, k5(true)).await;
        }
        let v5 = || {
            r.withdrawals
                .lock()
                .unwrap()
                .members_verified(Instant::now())
        };
        let v6 = || {
            r.withdrawals
                .lock()
                .unwrap()
                .members_verified_kind6(Instant::now())
        };
        while v5().is_err() {
            assert!(Instant::now() < deadline, "{:?}", v5());
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(v6().unwrap_err().contains("kind-6"), "{:?}", v6());
        // a non-member's kind-6 claim is not taken
        send(PeerId::random(), k6(true)).await;
        send(r.peers[0], k6(true)).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(v6().unwrap_err().contains("has not reported"), "{:?}", v6());
        send(r.peers[1], k6(true)).await;
        while v6().is_err() {
            assert!(Instant::now() < deadline, "{:?}", v6());
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            v5().is_ok(),
            "the kind-6 claims leave the kind-5 ones alone"
        );
    }

    #[tokio::test]
    async fn pooled_settles_lead_a_batch_and_a_finalize_on_another_tx_goes_again_as_r_a() {
        use crate::log_entry::{WD_FINALIZE, WD_ROLLBACK_EXPIRED, WD_ROLLBACK_STOLEN};
        let pf = leak(PF {
            clock: NOW,
            ..Default::default()
        });
        pf.wds_answers.lock().unwrap().extend([
            None,
            Some(crate::log_withdraw::rc::DIFFERENT_CONTENT),
            None,
        ]);
        let r = rig_e1(pf, true, None, None);
        {
            let mut w = r.withdrawals.lock().unwrap();
            w.offer(7, WD_ROLLBACK_EXPIRED, vec![7; 9], Instant::now());
            w.offer(9, WD_FINALIZE, vec![9; 9], Instant::now());
        }
        // no order and no idle batch due: the pooled proofs alone cut a batch; the refused finalize
        // is proposed again at once as R-a, with the same proof
        until("the settles are carried", || {
            pf.wds_adds.lock().unwrap().len() == 3
        })
        .await;
        let adds = pf.wds_adds.lock().unwrap().clone();
        assert_eq!(adds[0], (WD_ROLLBACK_EXPIRED, vec![7; 9]), "lowest S first");
        assert_eq!(adds[1], (WD_FINALIZE, vec![9; 9]));
        assert_eq!(adds[2], (WD_ROLLBACK_STOLEN, vec![9; 9]));
        for _ in 0..2 {
            assert!(matches!(ask(&r, place()).await, Reply::Committed { .. }));
        }
        assert_eq!(pf.wds_adds.lock().unwrap().len(), 3, "each settled once");
        assert!(r
            .withdrawals
            .lock()
            .unwrap()
            .for_batch(Instant::now(), 16)
            .is_empty());
    }

    #[tokio::test]
    async fn a_settle_refused_for_now_stays_pooled() {
        use crate::log_entry::WD_ROLLBACK_EXPIRED;
        let pf = leak(PF {
            clock: NOW,
            ..Default::default()
        });
        pf.wds_answers
            .lock()
            .unwrap()
            .push_back(Some(crate::log_withdraw::rc::RB_NOT_PAST_L));
        let r = rig_e1(pf, true, None, None);
        r.withdrawals
            .lock()
            .unwrap()
            .offer(7, WD_ROLLBACK_EXPIRED, vec![7; 9], Instant::now());
        until("tried", || pf.wds_adds.lock().unwrap().len() == 1).await;
        for _ in 0..2 {
            assert!(matches!(ask(&r, place()).await, Reply::Committed { .. }));
        }
        assert_eq!(pf.wds_adds.lock().unwrap().len(), 1, "waits RETRY_AFTER");
        let later = Instant::now() + crate::log_withdraw::RETRY_AFTER;
        assert_eq!(
            r.withdrawals.lock().unwrap().for_batch(later, 16).len(),
            1,
            "kept, and tried again later"
        );
    }

    #[tokio::test]
    async fn deposits_take_only_the_side_blob_slots_left() {
        let pf = leak(PF {
            clock: NOW,
            ..Default::default()
        });
        let r = rig_e1(pf, true, None, None);
        for i in 0..(MAX_SIDE_BLOBS as u8 + 3) {
            pool(&r, i + 1, u32::from(i));
        }
        until("two batches", || {
            pf.dep_adds.lock().unwrap().len() == MAX_SIDE_BLOBS + 3
        })
        .await;
        let adds = pf.dep_adds.lock().unwrap().clone();
        assert!(adds[..MAX_SIDE_BLOBS].iter().all(|(b, _)| *b == 1));
        assert!(adds[MAX_SIDE_BLOBS..].iter().all(|(b, _)| *b == 2));
    }

    const DUE: u64 = 1_000 + crate::unl_e2::REANCHOR_AT;

    #[tokio::test]
    async fn a_due_re_anchor_leads_one_anchor_only_e2_with_the_member_quorum() {
        let pf = leak(PF {
            clock: NOW,
            ..Default::default()
        });
        let f = e2f(DUE, 3, Duration::from_secs(3600));
        let r = rig_full(pf, true, None, None, true, Some(f));
        for _ in 0..3 {
            assert!(matches!(ask(&r, place()).await, Reply::Committed { .. }));
        }
        let adds = pf.e2_adds.lock().unwrap().clone();
        assert_eq!(adds.len(), 1, "ONE entry, in the first batch, not again");
        assert_eq!(adds[0].0, 1);
        let p = crate::log_entry::UnlPolicy {
            epoch: 2,
            prev_hash: [0xDD; 32],
            pinned_ledger_seq: DUE - crate::unl_e2::ANCHOR_LAG,
            quorum_num: 5,
            quorum_den: 6,
        };
        assert_eq!(
            *f.collected.lock().unwrap(),
            vec![p.clone()],
            "collected once, over the anchor-only step"
        );
        // the blob: [u32 BE 9 | the bundle | u32 BE len | the XCLK proof], no owner signature
        let proof = xclk_of(DUE);
        let mut want = 9u32.to_be_bytes().to_vec();
        want.extend([0xB5; 9]);
        want.extend((proof.len() as u32).to_be_bytes());
        want.extend(&proof);
        assert_eq!(adds[0].2, want);
        assert_eq!(adds[0].1, crate::log_entry::encode_unl_policy(&p, &want));
    }

    /// An owner-signed dial change held on the leader: framed with the members' quorum over EXACTLY the
    /// signed step and the owner bundle last; the slot is emptied. Before it is due for a re-anchor.
    #[tokio::test]
    async fn a_held_owner_dial_change_is_framed_with_the_owner_bundle() {
        use ed25519_dalek::Signer;
        let pf = leak(PF {
            clock: NOW,
            ..Default::default()
        });
        let f = e2f(1_100, 3, Duration::from_secs(3600));
        let p = crate::log_entry::UnlPolicy {
            epoch: 2,
            prev_hash: [0xDD; 32],
            pinned_ledger_seq: 1_092,
            quorum_num: 4,
            quorum_den: 5,
        };
        let d = crate::unl_e2::log_gov_digest(&[0x33; 20], &p, &E2_GEN);
        let sigs: Vec<u8> = [1u8, 3]
            .iter()
            .flat_map(|i| e2_role(*i).sign(&d).to_bytes())
            .collect();
        *f.owner.lock().unwrap() = Some(crate::unl_e2::OwnerDial {
            policy: p.clone(),
            owner_sigs: sigs.clone(),
        });
        let r = rig_full(pf, true, None, None, true, Some(f));
        for _ in 0..2 {
            assert!(matches!(ask(&r, place()).await, Reply::Committed { .. }));
        }
        let adds = pf.e2_adds.lock().unwrap().clone();
        assert_eq!(adds.len(), 1, "ONE entry");
        assert_eq!(*f.collected.lock().unwrap(), vec![p.clone()]);
        let proof = xclk_of(1_100);
        let mut want = 9u32.to_be_bytes().to_vec();
        want.extend([0xB5; 9]);
        want.extend((proof.len() as u32).to_be_bytes());
        want.extend(&proof);
        want.extend(&sigs);
        assert_eq!(adds[0].2, want);
        assert_eq!(adds[0].1, crate::log_entry::encode_unl_policy(&p, &want));
        assert!(f.owner.lock().unwrap().is_none(), "taken");
    }

    /// k - 1 roles: never framed (the producer re-verifies), and no anchor-only E2 is proposed meanwhile
    /// (not due). An anchor that fell out of [S - 256, S] is dropped for good.
    #[tokio::test]
    async fn a_held_owner_dial_change_fails_closed() {
        use ed25519_dalek::Signer;
        let pf = leak(PF {
            clock: NOW,
            ..Default::default()
        });
        let f = e2f(1_100, 3, Duration::from_secs(3600));
        let p = crate::log_entry::UnlPolicy {
            epoch: 2,
            prev_hash: [0xDD; 32],
            pinned_ledger_seq: 1_092,
            quorum_num: 4,
            quorum_den: 5,
        };
        let d = crate::unl_e2::log_gov_digest(&[0x33; 20], &p, &E2_GEN);
        let one = e2_role(1).sign(&d).to_bytes().to_vec();
        let held = crate::unl_e2::OwnerDial {
            policy: p.clone(),
            owner_sigs: [one.clone(), one].concat(),
        };
        *f.owner.lock().unwrap() = Some(held.clone());
        let r = rig_full(pf, true, None, None, true, Some(f));
        assert!(matches!(ask(&r, place()).await, Reply::Committed { .. }));
        assert!(pf.e2_adds.lock().unwrap().is_empty(), "the same role twice");
        assert_eq!(*f.owner.lock().unwrap(), Some(held), "kept for a retry");

        let pg = leak(PF {
            clock: NOW,
            ..Default::default()
        });
        let g = e2f(
            1_100 + crate::unl_e2::ANCHOR_W + 100,
            3,
            Duration::from_secs(3600),
        );
        *g.owner.lock().unwrap() = Some(crate::unl_e2::OwnerDial {
            policy: p.clone(),
            owner_sigs: [1u8, 3]
                .iter()
                .flat_map(|i| e2_role(*i).sign(&d).to_bytes())
                .collect(),
        });
        let r = rig_full(pg, true, None, None, true, Some(g));
        assert!(matches!(ask(&r, place()).await, Reply::Committed { .. }));
        assert!(pg.e2_adds.lock().unwrap().is_empty());
        assert!(
            g.owner.lock().unwrap().is_none(),
            "an anchor too old is dropped"
        );
        assert!(g.collected.lock().unwrap().is_empty(), "nothing collected");
    }

    #[tokio::test]
    async fn without_the_member_quorum_nothing_is_proposed_and_the_next_cycle_retries() {
        let pf = leak(PF {
            clock: NOW,
            ..Default::default()
        });
        let f = e2f(DUE, 1, Duration::from_millis(200));
        let r = rig_full(pf, true, None, None, true, Some(f));
        assert!(matches!(ask(&r, place()).await, Reply::Committed { .. }));
        assert!(pf.e2_adds.lock().unwrap().is_empty(), "fail closed");
        tokio::time::sleep(Duration::from_millis(250)).await;
        *f.signers.lock().unwrap() = 2;
        assert!(matches!(ask(&r, place()).await, Reply::Committed { .. }));
        assert_eq!(
            f.collected.lock().unwrap().len(),
            2,
            "retried the next cycle"
        );
        assert_eq!(pf.e2_adds.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn no_re_anchor_before_it_is_due_or_without_the_section() {
        let pf = leak(PF {
            clock: NOW,
            ..Default::default()
        });
        let f = e2f(DUE - 1, 3, Duration::from_millis(50));
        let r = rig_full(pf, true, None, None, true, Some(f));
        assert!(matches!(ask(&r, place()).await, Reply::Committed { .. }));
        let g = e2f(DUE, 3, Duration::from_millis(50));
        *g.section.lock().unwrap() = None;
        let pg = leak(PF {
            clock: NOW,
            ..Default::default()
        });
        let r2 = rig_full(pg, true, None, None, true, Some(g));
        assert!(matches!(ask(&r2, place()).await, Reply::Committed { .. }));
        assert!(
            f.collected.lock().unwrap().is_empty(),
            "not due: nobody is asked to sign"
        );
        assert!(
            g.collected.lock().unwrap().is_empty(),
            "no section: nobody is asked to sign"
        );
        assert!(pf.e2_adds.lock().unwrap().is_empty() && pg.e2_adds.lock().unwrap().is_empty());
        drop((r, r2));
    }

    #[tokio::test]
    async fn an_e2_waits_for_a_batch_without_e1() {
        let pf = leak(PF {
            clock: NOW,
            ..Default::default()
        });
        let f = e2f(DUE, 3, Duration::from_secs(3600));
        let r = rig_full(
            pf,
            true,
            None,
            Some(Duration::from_secs(3600)),
            true,
            Some(f),
        );
        for _ in 0..2 {
            assert!(matches!(ask(&r, place()).await, Reply::Committed { .. }));
        }
        assert_eq!(pf.e1_adds.lock().unwrap().len(), 1, "E1 in batch 1");
        let adds = pf.e2_adds.lock().unwrap().clone();
        assert_eq!(adds.len(), 1);
        assert_eq!(adds[0].0, 2, "E2 in batch 2, after the section's E1 change");
    }

    #[tokio::test]
    async fn an_e1_the_enclave_finds_nothing_to_change_in_is_settled_too() {
        let pf = leak(PF {
            clock: NOW,
            ..Default::default()
        });
        pf.e1_answers.lock().unwrap().push_back(Some(LOG_NOOP));
        let r = rig_e1(pf, true, None, Some(Duration::from_secs(3600)));
        for _ in 0..3 {
            assert!(matches!(ask(&r, place()).await, Reply::Committed { .. }));
        }
        assert_eq!(
            pf.e1_adds.lock().unwrap().len(),
            1,
            "NOOP settles it: no perpetual E1"
        );
    }

    #[tokio::test]
    async fn a_refused_e1_is_tried_again_later_not_every_batch() {
        let pf = leak(PF {
            clock: NOW,
            ..Default::default()
        });
        pf.e1_answers.lock().unwrap().push_back(Some(-70));
        let r = rig_e1(pf, true, None, Some(Duration::from_millis(300)));
        for _ in 0..3 {
            assert!(matches!(ask(&r, place()).await, Reply::Committed { .. }));
        }
        assert_eq!(
            pf.e1_adds.lock().unwrap().len(),
            1,
            "not again before the retry time"
        );
        tokio::time::sleep(Duration::from_millis(350)).await;
        assert!(matches!(ask(&r, place()).await, Reply::Committed { .. }));
        assert_eq!(
            pf.e1_adds.lock().unwrap().len(),
            2,
            "tried again after it, and accepted"
        );
        for _ in 0..2 {
            assert!(matches!(ask(&r, place()).await, Reply::Committed { .. }));
        }
        assert_eq!(pf.e1_adds.lock().unwrap().len(), 2);
    }

    /// G5 test blobs in the enclave's framing (log_propose::check_blob passes them).
    fn e8_blob(tag: u8) -> Vec<u8> {
        let mut b = vec![0xE5; 20];
        b.extend_from_slice(&2u32.to_be_bytes());
        b.extend_from_slice(&3u32.to_be_bytes());
        b.extend_from_slice(&2u64.to_be_bytes());
        b.extend_from_slice(&[tag; 32]);
        b.extend_from_slice(&[0x51; 72]);
        b.extend_from_slice(&8u32.to_be_bytes());
        b.extend_from_slice(b"QUORUMOK");
        b
    }
    fn e9_blob(tag: u8) -> Vec<u8> {
        let mut b = vec![1];
        b.extend_from_slice(&[tag; 92]);
        for p in [&b"QUORUMOK"[..], b"R", b"D"] {
            b.extend_from_slice(&(p.len() as u32).to_be_bytes());
            b.extend_from_slice(p);
        }
        b
    }

    /// The (begin, type) of every add made from `from` on, grouped by batch.
    fn batches(pf: &PF) -> Vec<Vec<u8>> {
        let mut out: Vec<(u32, Vec<u8>)> = vec![];
        for (b, t) in pf.adds.lock().unwrap().iter() {
            match out.last_mut() {
                Some((x, v)) if x == b => v.push(*t),
                _ => out.push((*b, vec![*t])),
            }
        }
        out.into_iter().map(|(_, v)| v).collect()
    }

    async fn until(what: &str, mut ok: impl FnMut() -> bool) {
        for _ in 0..250 {
            if ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("timed out waiting for {what}");
    }

    #[tokio::test]
    async fn a_gossiped_proposal_leads_a_batch_the_e8_last_and_alone_with_no_orders() {
        let pf = leak(PF {
            clock: NOW,
            ..Default::default()
        });
        let r = rig_e1(pf, true, None, None);
        let from = r.peers[0];
        for (kind, blob) in [(12, e8_blob(1)), (13, e9_blob(1))] {
            let m = LogInbound {
                author: from,
                msg: crate::log_wire::Parsed::Propose { kind, blob },
            };
            r._in.send(m).await.unwrap();
        }
        until("the proposal batch", || !batches(pf).is_empty()).await;
        assert!(matches!(ask(&r, place()).await, Reply::Committed { .. }));
        let b = batches(pf);
        assert_eq!(
            b[0],
            vec![13, 12],
            "the E9 first, the E8 last, and no order in its batch"
        );
        assert_eq!(
            b[1],
            vec![crate::log_entry::TYPE_PLACE],
            "the order in the next batch"
        );
        assert!(matches!(ask(&r, place()).await, Reply::Committed { .. }));
        assert_eq!(
            batches(pf).len(),
            3,
            "carried once: the enclave answered it"
        );
        assert!(batches(pf)[2] == vec![crate::log_entry::TYPE_PLACE]);
        assert!(
            r.net
                .0
                .lock()
                .unwrap()
                .iter()
                .all(|g| !matches!(g, crate::log_wire::LogGossip::Propose { .. })),
            "a gossiped proposal is not re-gossiped"
        );
    }

    #[tokio::test]
    async fn an_e8_batch_takes_no_orders_even_with_orders_waiting() {
        let pf = leak(PF {
            clock: NOW,
            ..Default::default()
        });
        // no certifier: the producer waits for each batch's certificate, which the test sends
        let r = rig_opts(pf, true, None, None, false);
        assert!(matches!(ask(&r, place()).await, Reply::Committed { .. }));
        // batch 1 is uncertified: an order and an E8 both wait for it
        let (tx, rx) = oneshot::channel();
        r.queue
            .send(Pending {
                req: place(),
                reply: tx,
            })
            .await
            .unwrap();
        let m = LogInbound {
            author: r.peers[0],
            msg: crate::log_wire::Parsed::Propose {
                kind: 12,
                blob: e8_blob(1),
            },
        };
        r._in.send(m).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(batches(pf).len(), 1, "nothing before batch 1 is certified");
        assert!(send_shares(&r._in, r._dir.path(), &r.peers, 1).await);
        until("batch 2", || batches(pf).len() >= 2).await;
        assert!(send_shares(&r._in, r._dir.path(), &r.peers, 2).await);
        let reply = tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(reply, Reply::Committed { seq: 3, .. }),
            "{reply:?}"
        );
        let b = batches(pf);
        assert_eq!(b[1], vec![12], "the E8 alone");
        assert_eq!(
            b[2],
            vec![crate::log_entry::TYPE_PLACE],
            "the waiting order after it"
        );
    }

    #[tokio::test]
    async fn two_e8s_go_in_two_batches_and_a_refused_one_is_dropped() {
        let pf = leak(PF {
            clock: NOW,
            ..Default::default()
        });
        pf.gov_answers.lock().unwrap().push_back(Some(-6018));
        let r = rig_e1(pf, true, None, None);
        for t in [1, 2] {
            let m = LogInbound {
                author: r.peers[0],
                msg: crate::log_wire::Parsed::Propose {
                    kind: 12,
                    blob: e8_blob(t),
                },
            };
            r._in.send(m).await.unwrap();
        }
        until("two proposal batches", || batches(pf).len() >= 2).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            batches(pf),
            vec![vec![12], vec![12]],
            "one E8 per batch; the refused one is not retried"
        );
    }

    #[tokio::test]
    async fn a_local_proposal_is_held_and_gossiped_once_even_off_the_leader() {
        let pf = leak(PF {
            clock: NOW,
            ..Default::default()
        });
        let r = rig_e1(pf, false, None, None);
        for want in [
            crate::log_propose::Added::New,
            crate::log_propose::Added::Known,
        ] {
            let (tx, rx) = oneshot::channel();
            r.propose
                .send(crate::log_propose::Local {
                    kind: 13,
                    blob: e9_blob(7),
                    reply: tx,
                })
                .await
                .unwrap();
            assert_eq!(rx.await.unwrap(), want);
        }
        let gossiped: Vec<_> = r
            .net
            .0
            .lock()
            .unwrap()
            .iter()
            .filter_map(|g| match g {
                crate::log_wire::LogGossip::Propose { kind, blob } => Some((*kind, blob.clone())),
                _ => None,
            })
            .collect();
        assert_eq!(
            gossiped,
            vec![(13, hex::encode(e9_blob(7)))],
            "gossiped once, as given"
        );
        assert!(
            batches(pf).is_empty(),
            "a member that is not leading only holds it"
        );
    }

    #[tokio::test]
    async fn a_node_that_is_not_producing_begins_nothing_and_answers_not_the_leader() {
        let pf = PF {
            clock: NOW,
            ..Default::default()
        };
        let r = rig(pf, false, None);
        assert_eq!(ask(&r, place()).await, Reply::NotLeader);
    }

    #[test]
    fn a_builder_open_at_two_ticks_running_is_alarmed_once_per_episode() {
        let mut l = LeftOpen::default();
        assert_eq!(l.observe(false, 4), None);
        assert_eq!(l.observe(true, 4), None, "one tick may race a begin");
        assert_eq!(l.observe(true, 4), Some(Alarm::BatchLeftOpen { seq: 4 }));
        assert_eq!(l.observe(true, 4), None, "once");
        assert_eq!(l.observe(false, 4), None, "closed: the episode ends");
        assert_eq!(l.observe(true, 5), None);
        assert_eq!(
            l.observe(true, 5),
            Some(Alarm::BatchLeftOpen { seq: 5 }),
            "a new episode"
        );
    }
}

#[cfg(test)]
mod cut_read_tests {
    use super::*;
    use crate::log_client::View;

    fn head(seq: u64, ch: u8) -> Head {
        Head {
            seq,
            t_batch: 0,
            chain_hash: [ch; 32],
            term: 1,
            fenced: false,
            on: true,
        }
    }

    /// The enclave as the cut reader sees it: each head read returns the next of `heads`.
    struct Seq {
        heads: Mutex<std::collections::VecDeque<Head>>,
        view: View,
        open: bool,
    }
    #[async_trait]
    impl Enclave for Seq {
        async fn head(&self) -> Result<Head, LogError> {
            Ok(self.heads.lock().unwrap().pop_front().expect("a head"))
        }
        async fn view(&self) -> Result<View, LogError> {
            Ok(self.view.clone())
        }
        async fn apply(&self, _: &ApplyInput<'_>) -> Result<crate::log_client::Applied, LogError> {
            unreachable!()
        }
        async fn builder_open(&self) -> Result<bool, LogError> {
            Ok(self.open)
        }
        async fn check_applied(
            &self,
            _: u64,
            _: u64,
            _: &[u8; 32],
            _: &[u8; 32],
            _: &[u8],
            _: bool,
        ) -> Result<(), LogError> {
            Ok(())
        }
    }
    struct Al;
    #[async_trait]
    impl crate::mrenclave_governance::AllowlistStatusSource for Al {
        async fn current(&self) -> Result<(u64, [u8; 32])> {
            Ok((3, [0xA1; 32]))
        }
    }

    fn enclave(h1: Head, h2: Head, view: View, open: bool) -> Seq {
        Seq {
            heads: Mutex::new([h1, h2].into_iter().collect()),
            view,
            open,
        }
    }

    #[tokio::test]
    async fn a_consistent_read_is_recorded_with_the_quiesce_flag_and_the_allowlist() {
        let health = LogHealth::new("follow");
        let v = View {
            seq: 7,
            chain_hash: [7; 32],
            digest: [0xD7; 32],
        };
        read_cut(
            &enclave(head(7, 7), head(7, 7), v, true),
            Some(&Al),
            true,
            &health,
        )
        .await;
        let s = health.snapshot();
        let c = s.cut.expect("recorded");
        assert_eq!(c.seq, 7);
        assert_eq!(c.chain_hash, hex::encode([7; 32]));
        assert_eq!(c.view_digest, hex::encode([0xD7; 32]));
        assert!(c.builder_open && c.read_while_quiesced && c.age_ms < 5_000);
        assert_eq!(s.enclave_seq, 7);
        let a = s.allowlist.expect("the allowlist head");
        assert_eq!((a.epoch, a.digest), (3, hex::encode([0xA1; 32])));
    }

    #[tokio::test]
    async fn a_read_across_two_seqs_is_not_recorded() {
        let health = LogHealth::new("follow");
        let v = View {
            seq: 7,
            chain_hash: [7; 32],
            digest: [0xD7; 32],
        };
        // the head moved between the view and the second head read
        read_cut(
            &enclave(head(7, 7), head(8, 8), v.clone(), false),
            None,
            true,
            &health,
        )
        .await;
        assert!(health.snapshot().cut.is_none());
        // the view is at another chain hash than the head
        let v2 = View {
            chain_hash: [9; 32],
            ..v
        };
        read_cut(
            &enclave(head(7, 7), head(7, 7), v2, false),
            None,
            true,
            &health,
        )
        .await;
        assert!(health.snapshot().cut.is_none());
    }
}

/// F3 (an aborted Path-A ceremony): the followers' enclaves were frozen by their export while the leader
/// committed batch N alone, then the ceremony was aborted and the frozen enclaves restarted. A restarted
/// enclave is amnesic: it applies a live batch but signs no APPLIED share for it. If it applies N before
/// its rejoin is accepted, N's share from it never exists, N is never certified, and the leader's next
/// batch waits for N's certificate forever. These run one such follower in the real loop over fakes.
#[cfg(test)]
mod abort_recovery_tests {
    use super::*;
    use crate::log_client::{rc, LogOutcome};
    use crate::log_follower::FollowerCfg;
    use crate::log_store::{encode_record, LogRecord, LogStore};
    use crate::log_wire::{parse_sig_entry, LogGossip, Share};
    use std::sync::Mutex;

    const TERM: u64 = 7;
    const VIEW: [u8; 32] = [0x5e; 32];

    fn rec1() -> LogRecord {
        let mut batch = vec![0u8; 108];
        batch[2] = 1;
        batch[100..108].copy_from_slice(&TERM.to_be_bytes());
        LogRecord {
            seq: 1,
            chain_hash: [1; 32],
            market_id: 0,
            batch,
            quote_blob: vec![9; 40],
            side_blobs: vec![],
            sig_bundle: vec![7; 72],
        }
    }

    fn entry(k: u8) -> Vec<u8> {
        let mut v = vec![0x02];
        v.extend([k; 32]);
        v.push(8);
        v.extend([0x30; 8]);
        v
    }

    /// The leader's APPLIED share for batch 1, as gossip from `author`.
    fn leader_share(author: PeerId) -> LogInbound {
        let (pubkey, der) = parse_sig_entry(&entry(0xaa)).unwrap();
        LogInbound {
            author,
            msg: Parsed::Applied(Share {
                seq: 1,
                term: TERM,
                chain_hash: [1; 32],
                view: VIEW,
                pubkey,
                der,
            }),
        }
    }

    #[derive(Default)]
    struct St {
        frozen: bool,
        amnesic: bool,
        target: Option<u64>,
        seq: u64,
        /// shares this enclave signed, per seq
        signed: Vec<u64>,
    }

    /// One enclave, modelled on the real one in the parts this needs: frozen (every call 503, as the
    /// Path-A freeze answers), amnesic after a restart until a rejoin target is set AND reached, and no
    /// APPLIED share for a batch applied while amnesic.
    struct Enc(Mutex<St>);

    fn frozen() -> LogError {
        LogError::Http {
            status: 503,
            body: "MIGRATION_FROZEN".into(),
        }
    }

    impl Enc {
        fn restart(&self) {
            let mut s = self.0.lock().unwrap();
            s.frozen = false;
            s.amnesic = true;
            s.target = None;
        }
    }

    #[async_trait]
    impl Enclave for Enc {
        async fn head(&self) -> Result<Head, LogError> {
            let s = self.0.lock().unwrap();
            if s.frozen {
                return Err(frozen());
            }
            Ok(Head {
                seq: s.seq,
                t_batch: 0,
                chain_hash: [s.seq as u8; 32],
                term: if s.seq > 0 { TERM } else { 0 },
                fenced: false,
                on: true,
            })
        }
        async fn view(&self) -> Result<crate::log_client::View, LogError> {
            let s = self.0.lock().unwrap();
            if s.frozen {
                return Err(frozen());
            }
            Ok(crate::log_client::View {
                seq: s.seq,
                chain_hash: [s.seq as u8; 32],
                digest: VIEW,
            })
        }
        async fn apply(&self, _: &ApplyInput<'_>) -> Result<crate::log_client::Applied, LogError> {
            let mut s = self.0.lock().unwrap();
            if s.frozen {
                return Err(frozen());
            }
            s.seq += 1;
            // the real order: the head moves, then amnesia is re-checked against the target, then sign
            if s.amnesic && s.target.is_some_and(|t| s.seq >= t) {
                s.amnesic = false;
            }
            if s.amnesic {
                return Ok(crate::log_client::Applied {
                    share: vec![],
                    view: Some(VIEW),
                });
            }
            let q = s.seq;
            s.signed.push(q);
            Ok(crate::log_client::Applied {
                share: entry(0xbb),
                view: Some(VIEW),
            })
        }
        async fn check_applied(
            &self,
            _: u64,
            _: u64,
            _: &[u8; 32],
            _: &[u8; 32],
            _: &[u8],
            _: bool,
        ) -> Result<(), LogError> {
            if self.0.lock().unwrap().frozen {
                return Err(frozen());
            }
            Ok(())
        }
    }

    #[async_trait]
    impl crate::log_rejoin::RejoinEnclave for Enc {
        async fn rejoin_challenge(&self) -> Result<[u8; 32], LogError> {
            if self.0.lock().unwrap().frozen {
                return Err(frozen());
            }
            Ok([1; 32])
        }
        async fn rejoin(&self, reports: &[u8]) -> Result<(), LogError> {
            let mut s = self.0.lock().unwrap();
            if s.frozen {
                return Err(frozen());
            }
            if !s.amnesic {
                return Ok(());
            }
            if reports.is_empty() {
                return Err(LogError::Enclave(LogOutcome::from_rc(rc::BAD_INPUT)));
            }
            // the members report the leader's head, 1: the target is the highest
            s.target = Some(1);
            if s.seq >= 1 {
                s.amnesic = false;
            }
            Ok(())
        }
    }

    /// Both other members serve record 1 and a head report; publishes are recorded.
    #[derive(Default)]
    struct Mesh(Mutex<Vec<LogGossip>>);

    #[async_trait]
    impl Net for Mesh {
        async fn fetch(
            &self,
            kind: FetchKind,
            seq: u64,
            _: PeerId,
        ) -> anyhow::Result<Option<Vec<u8>>> {
            Ok((kind == FetchKind::Record && seq == 1).then(|| encode_record(&rec1()).unwrap()))
        }
        async fn publish(&self, out: Outgoing) {
            self.0.lock().unwrap().push(out.gossip().clone());
        }
    }

    #[async_trait]
    impl crate::log_rejoin::RejoinNet for Mesh {
        async fn head_report(&self, _: PeerId, _: [u8; 32]) -> anyhow::Result<Option<Vec<u8>>> {
            Ok(Some(vec![0; crate::log_transport::HEAD_REPORT_LEN_V3]))
        }
    }

    /// The rehearsal's shape: frozen while the leader's share for N = 1 arrives (BadShare, kept as the
    /// operator's signal), then restarted. With no operator step the node rejoins first, applies N,
    /// signs it, and N's certificate forms from its share and the leader's re-sent one (the sweep's
    /// share request): final_seq reaches N.
    #[tokio::test]
    async fn a_follower_restarted_after_a_freeze_signs_the_leaders_head_and_it_certifies() {
        let (me, a, c) = (PeerId::random(), PeerId::random(), PeerId::random());
        let members = vec![me, a, c];
        let d = tempfile::tempdir().unwrap();
        let cfg = FollowerCfg {
            cert_sweep: Duration::from_millis(200),
            idle_probe: Duration::from_millis(50),
            ..FollowerCfg::default()
        };
        let f = Follower::new(
            cfg,
            other_members(&members, &me),
            LogStore::open(d.path()).unwrap(),
        );
        let e = Enc(Mutex::new(St {
            frozen: true,
            ..St::default()
        }));
        let net = Mesh::default();
        let health = LogHealth::new("follow");
        let (tx, rx) = mpsc::channel(16);
        let x = Synced;
        let parts = LoopParts {
            enclave: &e,
            net: &net,
            xrpl: &x,
            health: &health,
            me,
            tick: Duration::from_millis(50),
            rejoin_enclave: &e,
            rejoin_net: &net,
            peers: other_members(&members, &me),
            election: None,
            producer: None,
            xfer: None,
            proposals: None,
            proposal_drops: None,
            quiesce: Default::default(),
            allowlist: None,
            trust: None,
        };
        let run = run_follower(
            f,
            ViewBook::new(me, members.clone(), 16),
            SyncGate::new(Default::default()),
            rx,
            parts,
        );
        tokio::pin!(run);
        let deadline = tokio::time::sleep(Duration::from_secs(30));
        tokio::pin!(deadline);
        let mut phase = 0;
        let mut resent = 0usize;
        loop {
            tokio::select! {
                _ = &mut run => panic!("the loop ended"),
                _ = &mut deadline => panic!(
                    "never certified (phase {phase}): {:?}; signed {:?}",
                    health.snapshot(),
                    e.0.lock().unwrap().signed
                ),
                _ = tokio::time::sleep(Duration::from_millis(5)) => {
                    let s = health.snapshot();
                    match phase {
                        0 => {
                            // frozen: the leader's share arrives and cannot be checked
                            tx.send(leader_share(a)).await.unwrap();
                            phase = 1;
                        }
                        1 if s.recent_alarms.iter().any(|x| x.starts_with("BadShare")) => {
                            // the abort: the enclave restarts, amnesic
                            e.restart();
                            phase = 2;
                        }
                        2 => {
                            // the leader answers each share request with its share (share_to_resend)
                            let asks = net.0.lock().unwrap().iter().filter(|g| matches!(g, LogGossip::ShareRequest { seq: 1, .. })).count();
                            if asks > resent {
                                resent = asks;
                                tx.send(leader_share(a)).await.unwrap();
                            }
                            if s.final_seq == Some(1) {
                                break;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        let st = e.0.lock().unwrap();
        assert_eq!(st.signed, vec![1], "the restarted node signed N");
        assert!(!st.amnesic);
        let s = health.snapshot();
        assert_eq!(
            (s.enclave_seq, s.stored_seq, s.final_seq),
            (1, Some(1), Some(1))
        );
        assert!(
            net.0
                .lock()
                .unwrap()
                .iter()
                .any(|g| matches!(g, LogGossip::Applied { seq: 1, .. })),
            "its share for N was published"
        );
    }

    struct Synced;

    #[async_trait]
    impl XrplSource for Synced {
        async fn server_info(&self) -> Result<ServerInfo> {
            Ok(ServerInfo {
                server_state: "full".into(),
                peers: 10,
                validated_seq: 100,
                validated_age_s: 1,
            })
        }
    }
}

#[cfg(test)]
#[path = "log_term_tie_tests.rs"]
mod term_tie_tests;
