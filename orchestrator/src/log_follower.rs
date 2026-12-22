//! The follower: applies the replicated log strictly in seq order.
//!
//! One [`Follower::step`] tries the next seq (`head + 1`): fetch the record from member peers (bounded,
//! each peer once), check it against its announcement, hand it to the enclave, and act on the enclave's
//! answer:
//!
//! - applied → store the record durably, THEN announce it and publish this node's APPLIED share;
//! - BAD_SIG / BAD_BLOB / a refused record → try the next peer; when every peer's copy fails, raise an
//!   alarm for that seq once (BAD_SIG from every copy means a non-member or forged signature on the log).
//!   A step asks each peer at most once; the caller paces the steps — never a tight retry loop;
//! - STALE → fetch a quorum certificate (checked in the enclave) and retry with it; while none exists,
//!   wait, and alarm once the seq has been stale for `stale_alarm_after`;
//! - NOT_YET / GAP / enclave unavailable → wait and retry;
//! - DIVERGED / FENCED / a prologue failure → halt: nothing more is applied on this node;
//! - REFUSED (this node NACKed that exact batch) → skip that copy, like a badly signed one, with no alarm.
//!
//! An uncertified head batch of this node's own that stays without a certificate for
//! `abandon_after` (twice the enclave's live window) is retired ([`Follower::try_abandon`]): the other
//! members' enclaves are asked for NACKs over it, and with enough of them this node's enclave retires
//! it and fences; the certified state transfer then takes the node to the certified parent view.
//!
//! APPLIED shares from peers are verified in the enclave one by one before they are collected, and the
//! assembled certificate is verified at quorum before it is stored, so a stored certificate is one the
//! enclave accepts. The collection window is anchored to this node's OWN last stored seq.
#![allow(dead_code)]

use crate::log_client::{Applied, ApplyInput, Head, LogError, LogOutcome};
use crate::log_store::{decode_cert, decode_record, Cert, LogRecord, LogStore};
use crate::log_transport::{LogInbound, NackRequest, NackResponse, Outgoing};
use crate::log_wire::{
    parse_sig_entry, verify_fetched, Announce, CertCollector, FetchKind, FetchPlan, Parsed, Share,
    ShareOutcome,
};
use async_trait::async_trait;
use libp2p::PeerId;
use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant};

/// What the follower needs from its enclave.
#[async_trait]
pub trait Enclave: Send + Sync {
    async fn head(&self) -> Result<Head, LogError>;
    /// This node's replicated view (seq, chain hash, state digest).
    async fn view(&self) -> Result<crate::log_client::View, LogError>;
    /// Apply one batch: this node's APPLIED share (empty when it signs none) and post-batch view.
    async fn apply(&self, input: &ApplyInput<'_>) -> Result<Applied, LogError>;
    /// 10d-1d: whether a batch is being built in the enclave (begin..commit). A fake that does not
    /// model the builder answers false.
    async fn builder_open(&self) -> Result<bool, LogError> {
        Ok(false)
    }
    async fn check_applied(
        &self,
        seq: u64,
        term: u64,
        chain_hash: &[u8; 32],
        view: &[u8; 32],
        bundle: &[u8],
        quorum: bool,
    ) -> Result<(), LogError>;
    /// Retire this node's own uncertified head batch `batch` with the other members' NACKs over it
    /// (concatenated). On `Ok` the enclave is fenced at that head. A fake that does not model it
    /// does not run it.
    async fn abandon(&self, _batch: &[u8], _nacks: &[u8]) -> Result<(), LogError> {
        Err(LogError::Enclave(LogOutcome::NotRun))
    }
    /// #282 (W): this node's APPLIED share over its OWN head batch `batch` (`auth`: its member signature
    /// entry over the batch), which the enclave signs only against `share`, another member's APPLIED
    /// share entry over the same batch and view, and never a batch it promised not to sign. `Ok` is
    /// this node's share entry. A fake that does not model it does not run it.
    async fn cosign(
        &self,
        _batch: &[u8],
        _auth: &[u8],
        _share: &[u8],
    ) -> Result<Vec<u8>, LogError> {
        Err(LogError::Enclave(LogOutcome::NotRun))
    }
    /// Tell the enclave that its head is certified (`bundle`: the stored certificate's share entries).
    /// The enclave checks it over its own head and view. A fake that does not model it does not run it.
    async fn note_certified(&self, _bundle: &[u8]) -> Result<(), LogError> {
        Err(LogError::Enclave(LogOutcome::NotRun))
    }
}

/// The one member signature entry (`pk33 | u8 len | DER`) a stored record's signature bundle carries:
/// the batch author's. The producer stores a quorum bundle of that one entry; a bare entry is read too.
pub fn authorship_entry(sig_bundle: &[u8]) -> Option<Vec<u8>> {
    if parse_sig_entry(sig_bundle).is_ok() {
        return Some(sig_bundle.to_vec());
    }
    if sig_bundle.get(..4)? != 1u32.to_le_bytes() || sig_bundle.get(4..8)? != 1u32.to_le_bytes() {
        return None;
    }
    let e = sig_bundle.get(8..)?;
    parse_sig_entry(e).ok()?;
    Some(e.to_vec())
}

/// An apply refusal that a quorum certificate lifts: the batch left the live window (STALE), or this
/// node's signing horizon after an enclave start refuses to apply it live (#282, -260).
fn needs_cert(code: i64) -> bool {
    code == crate::log_client::rc::STALE || code == crate::log_client::rc::HORIZON
}

/// A batch by its seq and chain hash.
type SeqChain = (u64, [u8; 32]);

/// #282 (b): the batches (seq, chain hash) this node holds a verified APPLIED share of another member
/// for and has not applied yet. Shared with the task that answers the members' NACK requests: a NACK
/// over such a batch is not asked of the enclave, because this node applies the batch on that share
/// (the witnessed apply) instead, and a NACK signed first would leave the batch neither certifiable nor
/// retirable.
///
/// #189: the same server notes here every batch its enclave signed a NACK over (`nacked`). That NACK
/// is this node's enclave declaring it will never sign that batch: the batch is being retired, and the
/// view compare raises no alarm for a member's report of exactly that batch at that seq.
#[derive(Debug, Clone, Default)]
pub struct WitnessBook(
    std::sync::Arc<std::sync::Mutex<HashSet<SeqChain>>>,
    std::sync::Arc<std::sync::atomic::AtomicU64>,
    std::sync::Arc<std::sync::Mutex<std::collections::BTreeSet<SeqChain>>>,
);

/// #189: at most this many NACKed batches are remembered (the lowest seqs leave first).
const NACKED_MAX: usize = 256;

impl WitnessBook {
    /// The NACK server's rule: true (and counted) iff this node holds a witness for `batch`, so its
    /// enclave is not asked for a NACK over it.
    pub fn declines_nack(&self, batch: &[u8]) -> bool {
        let held = self.holds_for(batch);
        if held {
            self.1.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        held
    }
    fn declined(&self) -> u64 {
        self.1.load(std::sync::atomic::Ordering::Relaxed)
    }
    /// Whether this node holds a witness for the batch `batch` (its seq and chain hash).
    pub fn holds_for(&self, batch: &[u8]) -> bool {
        use sha2::{Digest, Sha256};
        let Some(seq) = crate::log_store::batch_seq(batch) else {
            return false;
        };
        let chain: [u8; 32] = Sha256::digest(batch).into();
        self.holds(seq, &chain)
    }
    pub fn holds(&self, seq: u64, chain: &[u8; 32]) -> bool {
        self.0.lock().is_ok_and(|b| b.contains(&(seq, *chain)))
    }
    pub(crate) fn insert(&self, seq: u64, chain: [u8; 32]) {
        if let Ok(mut b) = self.0.lock() {
            b.insert((seq, chain));
        }
    }
    fn remove(&self, seq: u64, chain: &[u8; 32]) {
        if let Ok(mut b) = self.0.lock() {
            b.remove(&(seq, *chain));
        }
    }
    /// Keep only the seqs above `anchor` (this node's last stored seq).
    fn keep_above(&self, anchor: u64) {
        if let Ok(mut b) = self.0.lock() {
            b.retain(|(q, _)| *q > anchor);
        }
    }
    /// #189: the NACK server's note: this node's enclave signed a NACK over the batch at `seq` with
    /// chain hash `chain`.
    pub fn note_nacked(&self, seq: u64, chain: [u8; 32]) {
        if let Ok(mut b) = self.2.lock() {
            b.insert((seq, chain));
            while b.len() > NACKED_MAX {
                b.pop_first();
            }
        }
    }
    /// #189: whether this node's enclave signed a NACK over exactly that batch (seq and chain hash).
    pub fn nacked(&self, seq: u64, chain: &[u8; 32]) -> bool {
        self.2.lock().is_ok_and(|b| b.contains(&(seq, *chain)))
    }
    /// Keep only the NACKed batches above `floor` (the view compare's window below this node's head).
    fn keep_nacked_above(&self, floor: u64) {
        if let Ok(mut b) = self.2.lock() {
            b.retain(|(q, _)| *q > floor);
        }
    }
}

/// R1: one of this node's own batches with another member's share held for it and not cosigned yet:
/// what the enclave's cosign takes (the batch, this node's authorship entry over it, the share entry).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingCosign {
    pub seq: u64,
    pub batch: Vec<u8>,
    pub auth: Vec<u8>,
    pub share: Vec<u8>,
}

/// R1: this node's pending cosigns, shared with the task that answers the members' head-report
/// requests. A head report over a stale head this node did not sign says MAY_SIGN 0, and the enclave
/// seals that as a promise never to cosign the head. That task therefore cosigns every pending batch
/// first (the enclave seals SIGNED for it), so a promise is never made over a share this node already
/// holds. Only a share still in flight when a member asks remains (see docs on the log's anti-rollback).
///
/// The same task notes here the last head this node's enclave reported MAY_SIGN 0 for (the enclave
/// sealed a promise never to sign it); the follower reads it for the leadership step-down
/// ([`Follower::yields_leadership`]).
#[derive(Debug, Clone, Default)]
pub struct CosignBook(
    std::sync::Arc<std::sync::Mutex<BTreeMap<u64, PendingCosign>>>,
    std::sync::Arc<std::sync::Mutex<Option<PromisedHead>>>,
);

/// A head (seq, chain hash) this node's enclave promised never to sign (it reported MAY_SIGN 0).
pub type PromisedHead = (u64, [u8; 32]);

impl CosignBook {
    /// The pending cosigns, lowest seq first.
    pub fn pending(&self) -> Vec<PendingCosign> {
        self.0
            .lock()
            .map(|b| b.values().cloned().collect())
            .unwrap_or_default()
    }
    fn replace(&self, m: BTreeMap<u64, PendingCosign>) {
        if let Ok(mut b) = self.0.lock() {
            *b = m;
        }
    }
    /// This node's enclave reported MAY_SIGN 0 for its head (seq, chain): it promised never to sign it.
    pub fn note_promise(&self, head: (u64, [u8; 32])) {
        if let Ok(mut p) = self.1.lock() {
            *p = Some(head);
        }
    }
    /// The last head this node's enclave promised never to sign, if any was reported.
    pub fn promised(&self) -> Option<(u64, [u8; 32])> {
        self.1.lock().ok().and_then(|p| *p)
    }
}

/// The most witness shares kept per seq (one per member is enough; the bound keeps a flood out).
const WITNESSES_PER_SEQ: usize = 4;

/// A share's signature entry, as the enclave reads one (`pk33 | u8 len | DER`).
fn share_entry(s: &Share) -> Option<Vec<u8>> {
    let len = u8::try_from(s.der.len()).ok()?;
    let mut e = Vec::with_capacity(34usize.checked_add(s.der.len())?);
    e.extend_from_slice(&s.pubkey);
    e.push(len);
    e.extend_from_slice(&s.der);
    Some(e)
}

/// A peer's APPLIED share the enclave has not checked yet. It cannot be collected (see [`check_share`]).
#[derive(Debug, Clone)]
pub struct UncheckedShare {
    share: Share,
    author: PeerId,
}

impl UncheckedShare {
    pub fn seq(&self) -> u64 {
        self.share.seq
    }
}

/// A peer's APPLIED share the enclave verified. The field is private: only [`check_share`] makes one.
#[derive(Debug, Clone)]
pub struct CheckedShare(Share);

/// The enclave's verdict on one peer share.
#[derive(Debug, Clone)]
pub enum ShareCheck {
    Verified(CheckedShare),
    Bad { seq: u64, author: PeerId },
}

/// Check one peer's APPLIED share in the enclave (on its own, not at quorum). Holds no follower state, so
/// the node loop runs it in flight beside its other branches. The assembled certificate is checked again
/// at quorum before it is stored, against the enclave's state at that moment.
pub async fn check_share(enclave: &dyn Enclave, u: UncheckedShare) -> ShareCheck {
    let s = u.share;
    let one = crate::quorum_bundle::build(&[(s.pubkey.to_vec(), s.der.clone())]);
    match enclave
        .check_applied(s.seq, s.term, &s.chain_hash, &s.view, &one, false)
        .await
    {
        Ok(()) => ShareCheck::Verified(CheckedShare(s)),
        Err(_) => ShareCheck::Bad {
            seq: s.seq,
            author: u.author,
        },
    }
}

/// What the follower needs from the network.
#[async_trait]
pub trait Net: Send + Sync {
    async fn fetch(
        &self,
        kind: FetchKind,
        seq: u64,
        peer: PeerId,
    ) -> anyhow::Result<Option<Vec<u8>>>;
    async fn publish(&self, out: Outgoing);
    /// Ask one member peer for a NACK over a batch (its enclave decides). A fake without it has none.
    async fn nack(&self, _peer: PeerId, _req: NackRequest) -> anyhow::Result<NackResponse> {
        anyhow::bail!("no NACK transport")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Alarm {
    /// Every copy of `seq` fetched was refused BAD_SIG: not signed by a current member.
    NonMemberSig { seq: u64 },
    /// Every copy of `seq` fetched was unusable (malformed, wrong blob, wrong hash); `code` is the last.
    BadRecord { seq: u64, code: i64 },
    /// `seq` needs a quorum certificate and none has been found for `secs`.
    Stale { seq: u64, secs: u64 },
    /// This node can no longer follow the log.
    Halted { seq: u64, code: i64 },
    /// APPLIED shares for two different chain hashes at one seq.
    CertConflict { seq: u64 },
    /// APPLIED shares for one batch over two different post-batch views: members disagree on the state
    /// after the same batch (10d (a)). The view that reaches the quorum is certified; the other is not.
    CertViewConflict { seq: u64 },
    /// A peer's APPLIED share did not verify in the enclave.
    BadShare { seq: u64, author: PeerId },
    /// #282: this node's enclave refused to cosign its own batch at `seq` for a reason that is not the
    /// batch leaving the live window (`code`: not its head, not its own, its own share as the witness).
    CosignRefused { seq: u64, code: i64 },
    /// #282 (b): this node's enclave refused a witnessed apply at `seq` (`code`: the witness is this
    /// node's own share, does not verify, or this node NACKed the batch before the share reached it).
    WitnessRefused { seq: u64, code: i64 },
    /// The record applied but could not be stored.
    StoreFailed { seq: u64 },
    /// The enclave head is at `seq` but the store holds only up to `stored` and cannot be repaired from
    /// peers: this node is stuck (it applies nothing wrong, but it applies nothing).
    StoreBehind { seq: u64, stored: Option<u64> },
    /// C1: a majority of members agree on the view at `seq` and THIS node does not.
    ViewMinority { seq: u64 },
    /// C1: a majority agree at `seq` and `peer` does not.
    ViewPeerOdd { seq: u64, peer: PeerId },
    /// C1: no view at `seq` can reach a majority.
    ViewSplit { seq: u64 },
    /// C1: `peer` reported two different views for `seq`.
    ViewEquivocation { seq: u64, peer: PeerId },
    /// S0: the enclave reports fenced; this node takes no part (repair is an operator action).
    Fenced,
    /// D11.3 rejoin: the members' reports prove a fork (the enclave fenced itself).
    RejoinFork,
    /// 10d-1d R5': the enclave's batch builder stayed open across two loop ticks with no batch of
    /// this process in flight: a producer died (or a commit failed) between begin and commit. The
    /// enclave refuses begin and apply until it restarts, and reads are refused. Recovery: restart the
    /// enclave service (it reloads its last seal and rejoins), not only the orchestrator.
    BatchLeftOpen { seq: u64 },
    /// 10d-1d O-b: this node's stored batch `seq` (its term `term`) never got a certificate, and the
    /// cluster certified a different batch at `seq`. The batch is orphaned: its orders are not in the
    /// cluster's history, and this node halts (it is recovered by operator action).
    Orphaned { seq: u64, term: u64 },
    /// O-c: this node took the cluster's certified state at `seq` from `peer` (its store restarted there).
    Reinstalled { seq: u64, peer: PeerId },
    /// O-c: a state transfer could not complete; the node stays halted and tries again.
    XferFailed { why: String },
    /// D11.3 rejoin: `rounds` consecutive rounds without a quorum of reports (this node stays amnesic:
    /// it applies, but it cannot lead, sign or certify).
    RejoinStuck { rounds: u32 },
    /// 10d-1c Q-P5: this node's producer left a batch OPEN in its enclave that cannot be committed (or a
    /// commit's outcome is unknown). The node stopped and resigned; an operator must RESTART THE ENCLAVE
    /// (the unsealed batch is dropped, nothing was signed or published) and the node rejoins.
    ProducerWedged { seq: u64, why: String },
    /// This node's own head batch `seq` stayed without a certificate past twice the live window, the
    /// other members' enclaves NACKed it (`nacks` of them), and this node's enclave retired it: the
    /// node is fenced at `seq` until the certified state transfer takes it to the certified parent
    /// view (or a later certified view). The batch's orders are not in the cluster's history; the
    /// record is kept aside in the store.
    Abandoned { seq: u64, nacks: usize },
    /// 10d-1c P4.3: the enclave refused this node's matcher proposal for `taker` twice, after a book
    /// re-read: a host matcher bug (the enclave refused it, so nothing wrong was applied).
    MatcherRefused { seq: u64, taker: u64, code: i64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    Applied {
        seq: u64,
    },
    /// No member has the next record (yet).
    Idle,
    /// Retry the same seq later.
    Wait(&'static str),
    /// This node has stopped following (code of the refusal).
    Halted(i64),
    /// The enclave is not in log mode.
    Off,
}

/// What the producing leader may do at the next seq ([`Follower::prepare_build`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildGate {
    /// Begin the next batch.
    Go,
    /// A member's batch at the next seq was applied here (adopted), signed and announced like any
    /// follower apply; build nothing this tick.
    Adopted { seq: u64 },
    /// Build nothing yet.
    Hold(&'static str),
}

#[derive(Debug, Clone)]
pub struct FollowerCfg {
    pub max_fetch_attempts: usize,
    pub stale_alarm_after: Duration,
    /// How far around this node's own position announcements and shares are kept.
    pub window: u64,
    /// Distinct APPLIED shares that make a certificate (the sealed quorum; 2 of 3).
    pub quorum_shares: usize,
    /// 10d-1d F4: a stored batch still without a certificate after this long is asked for one from the
    /// peers. A share the transport dropped then delays "final"; it never loses it.
    pub cert_sweep: Duration,
    /// A peer whose fetch failed (timed out, dropped) is skipped by every fetch for this long, doubling
    /// on each further failure up to `peer_backoff_max`; its first answer clears it. The loop is one
    /// task: one unreachable member must not cost every round a full transport timeout.
    pub peer_backoff: Duration,
    pub peer_backoff_max: Duration,
    /// With no announcement of the next seq, the peers are still asked for it this often (an
    /// announcement can be lost), never by the producing leader (its head is the tip).
    pub idle_probe: Duration,
    /// This node's own head batch without a certificate this long is retired with the members' NACKs
    /// ([`Follower::try_abandon`]): twice the enclave's live window (PERP_LOG_LAG_SECS = 60), after
    /// which no member can still apply it live, so no certificate for it can still form.
    pub abandon_after: Duration,
    /// Between two NACK rounds for one batch (a round that found too few NACKs, or a refusal).
    pub abandon_retry: Duration,
    /// Leadership step-down (liveness): this node stops standing for leadership once its own head batch
    /// is uncertified, past `abandon_after`, promised (its enclave reported MAY_SIGN 0 for it, so it never
    /// signs it) and this many CONSECUTIVE NACK rounds over it came back short
    /// ([`Follower::yields_leadership`]). While it leads, the producer holds the next batch until that
    /// head is certified, so a member without the batch must lead to build the seq afresh.
    ///
    /// 12 rounds: at the default `abandon_retry` (10 s) that is two minutes of short rounds AFTER the
    /// two-minute `abandon_after`. A tie that resolves on its own does it within a few rounds: the
    /// other holder retires first and is reinstalled at N − 1, after which its NACK arrives (the gen16
    /// SIM rehearsal's G7 tie: the second holder was short for about four rounds, 42 s). 12 is three
    /// times that, so the step-down does not fire in a tie that is still resolving.
    pub yield_after_short: u32,
}

impl Default for FollowerCfg {
    fn default() -> Self {
        Self {
            max_fetch_attempts: 4,
            stale_alarm_after: Duration::from_secs(60),
            window: 256,
            quorum_shares: 2,
            cert_sweep: Duration::from_secs(5),
            peer_backoff: Duration::from_secs(30),
            peer_backoff_max: Duration::from_secs(300),
            idle_probe: Duration::from_secs(5),
            abandon_after: Duration::from_secs(120),
            abandon_retry: Duration::from_secs(10),
            yield_after_short: 12,
        }
    }
}

/// The NACK / ABANDON state, for the operator status.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct AbandonStatus {
    /// "idle" (the head is certified, or no own batch at the head), "waiting" (an own uncertified head,
    /// younger than `abandon_after`), "collecting" (asking the members for NACKs), "short" (the last
    /// round found too few), "refused" (this node's enclave refused the ABANDON), "signed" (#282: this
    /// node signed a share for that head batch, so its enclave never retires it, -261; no further round
    /// runs for it), "abandoned" (retired; the state transfer takes the node on).
    pub state: &'static str,
    /// This node's own uncertified head batch: its seq and how long it has stayed without a certificate.
    pub uncertified_seq: Option<u64>,
    pub uncertified_for_ms: Option<u64>,
    /// NACK rounds run (all batches).
    pub rounds: u64,
    /// NACKs the last round collected, and how many the enclave needs.
    pub nacks_collected: usize,
    pub nacks_needed: usize,
    /// The last refusal code: a member's enclave refusing a NACK, or this node's refusing the ABANDON.
    pub last_refusal: Option<i64>,
    /// The last batch this node retired: its seq and chain hash (hex).
    pub last_abandoned_seq: Option<u64>,
    pub last_abandoned_chain: Option<String>,
    /// Consecutive NACK rounds over the current own head batch that came back short.
    pub short_rounds: u32,
    /// This node does not stand for leadership because of its own head batch
    /// ([`Follower::yields_leadership`]).
    pub yielding: bool,
}

/// #282 (W): the leader's own share, for the operator status. A batch this node built gets its APPLIED
/// share only by a cosign against the first verified share of another member.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct CosignStatus {
    /// "idle" (no own batch waiting for a witness), "waiting" (an own uncertified batch, no other
    /// member's share yet), "retrying" (the last call did not run or was transient; it is tried again),
    /// "cosigned" (the last own batch got this node's share), "stale" (the last own batch left the live
    /// window before a witness came: never cosigned; it certifies only with both other members' shares,
    /// or is retired by NACK / ABANDON), "refused" (the enclave refused for another reason: an alarm).
    pub state: &'static str,
    /// The own batch the state is about.
    pub seq: Option<u64>,
    /// Cosign calls made (all batches), and how many returned a share.
    pub calls: u64,
    pub cosigned: u64,
    /// Own batches never cosigned because they left the live window first (-262).
    pub stale: u64,
    /// The last own batch left uncosigned that way.
    pub last_stale_seq: Option<u64>,
    /// The last code the enclave refused a cosign with.
    pub last_refusal: Option<i64>,
    /// #282 (b): late member shares this node relayed to the members after its own batch went stale
    /// (the third member applies the batch on it).
    pub relayed: u64,
    /// Batches this node applied stale on another member's share (the witnessed apply), and signed.
    pub witnessed: u64,
    /// Witnessed applies the enclave refused, and the last code.
    pub witness_refusals: u64,
    pub last_witness_refusal: Option<i64>,
    /// NACK requests this node declined because it holds a witness for that batch.
    pub nacks_declined: u64,
}

/// One own batch waiting for its cosign.
#[derive(Debug, Clone)]
struct CosignSeq {
    chain: [u8; 32],
    /// A verified share of another member over this batch, not tried yet.
    witness: Option<Share>,
    /// The enclave's final answer for this batch (0: cosigned); never asked again.
    done: Option<i64>,
    /// Not before this instant (a retry after a call that did not run).
    next: Option<Instant>,
}

pub struct Follower {
    cfg: FollowerCfg,
    members: Vec<PeerId>,
    store: LogStore,
    collector: CertCollector,
    announced: BTreeMap<u64, (Announce, PeerId)>,
    /// Quorum certificates verified in the enclave for seqs this node has not stored yet.
    pending_certs: BTreeMap<u64, Cert>,
    stale_since: Option<(u64, Instant)>,
    /// 10d-1d F1: every stored seq up to here has a certificate (cached; it only moves forward).
    final_seq: Option<u64>,
    /// 10d-1d F4: the lowest stored seq without a certificate, and since when it has been that.
    cert_gap: Option<(u64, Instant)>,
    /// The last seq whose certificate this node handed its enclave, and when (`note_head_cert`).
    noted: Option<(u64, Instant)>,
    /// 10d-1d O-b: this node's own batch that the cluster replaced (seq, term). Sticky.
    orphaned: Option<(u64, u64)>,
    /// The view compare put this node in the minority at a seq whose batch is its own last stored one
    /// and uncertified (when it was first seen): an orphan candidate, checked before halting.
    odd_uncertified: Option<(u64, Instant)>,
    /// 10d-1d F4: this node's published APPLIED share per seq (within the window), and when it was last
    /// re-sent on a member's request.
    own_shares: BTreeMap<u64, (Outgoing, Option<Instant>)>,
    /// 10d-1d F4: the counter of this node's share requests.
    share_requests: u64,
    /// 10d-1d R3: the highest seq a member announced (within the window).
    max_announced: Option<u64>,
    /// Peers skipped by fetches until the instant, and the backoff that got them there.
    unreachable: std::collections::HashMap<PeerId, (Instant, Duration)>,
    /// When `step` last asked for an unannounced next seq.
    last_probe: Option<Instant>,
    /// This node is the producing leader (set by the loop before each follow round).
    leading: bool,
    /// The election term this node knows (set by the loop with `leading`): a fetched batch of a lower
    /// term makes `step` look for a higher-term copy at the same seq first (Raft: a higher term's entry
    /// supersedes an uncommitted lower one).
    term_hint: Option<u64>,
    /// Term start: the (term, seq) the build gate last opened for; within that term the producer builds
    /// on without asking the members again, until a member announces a seq at or past the next one.
    build_ok: Option<(u64, u64)>,
    /// The (term, seq) the build gate last asked the members about while it held, and when.
    build_probe: Option<(u64, u64, Instant)>,
    raised: HashSet<Alarm>,
    alarms: Vec<Alarm>,
    halted: Option<i64>,
    /// This node's own uncertified head batch (seq, chain hash) and since when it has been that.
    uncertified_head: Option<(u64, [u8; 32], Instant)>,
    /// When the next NACK round may run.
    abandon_next: Option<Instant>,
    abandon: AbandonStatus,
    /// The head batch (seq, chain) this node's enclave refused to retire because it signed a share for
    /// it (-261): no further NACK round is run for it.
    abandon_signed: Option<(u64, [u8; 32])>,
    /// #282: this node's member key (its batches' authorship signatures carry it): set by the operator
    /// configuration, or learned from this node's own commit.
    own_key: Option<[u8; 33]>,
    /// #282: this node's own batches waiting for a cosign, by seq.
    cosign: BTreeMap<u64, CosignSeq>,
    cosign_status: CosignStatus,
    /// #282 (b): verified APPLIED shares of other members for seqs above this node's head.
    witnesses: BTreeMap<u64, Vec<Share>>,
    witness_book: WitnessBook,
    /// R1: `cosign`'s pending entries, for the head-report server.
    cosign_book: CosignBook,
}

impl Follower {
    /// `members`: the other member peers (this node excluded).
    pub fn new(cfg: FollowerCfg, members: Vec<PeerId>, store: LogStore) -> Self {
        let collector = CertCollector::new(cfg.quorum_shares, cfg.window);
        Self {
            cfg,
            members,
            store,
            collector,
            announced: BTreeMap::new(),
            pending_certs: BTreeMap::new(),
            stale_since: None,
            final_seq: None,
            cert_gap: None,
            noted: None,
            orphaned: None,
            odd_uncertified: None,
            own_shares: BTreeMap::new(),
            share_requests: 0,
            max_announced: None,
            unreachable: std::collections::HashMap::new(),
            last_probe: None,
            leading: false,
            term_hint: None,
            build_ok: None,
            build_probe: None,
            raised: HashSet::new(),
            alarms: Vec::new(),
            halted: None,
            uncertified_head: None,
            abandon_next: None,
            abandon: AbandonStatus {
                state: "idle",
                ..AbandonStatus::default()
            },
            abandon_signed: None,
            own_key: None,
            cosign: BTreeMap::new(),
            cosign_status: CosignStatus {
                state: "idle",
                ..CosignStatus::default()
            },
            witnesses: BTreeMap::new(),
            witness_book: WitnessBook::default(),
            cosign_book: CosignBook::default(),
        }
    }

    /// R1: the book this node's head-report server reads (it cosigns these before it reports).
    pub fn cosign_book(&self) -> CosignBook {
        self.cosign_book.clone()
    }

    /// Use `book` (shared with this node's head-report server) as the cosign book.
    pub fn set_cosign_book(&mut self, book: CosignBook) {
        self.cosign_book = book;
        self.sync_cosign_book();
    }

    /// R1: publish the batches waiting for a cosign with a witness in hand to the cosign book.
    fn sync_cosign_book(&self) {
        let mut m = BTreeMap::new();
        for (&seq, c) in &self.cosign {
            let (None, Some(w)) = (c.done, c.witness.as_ref()) else {
                continue;
            };
            let Ok(Some(rec)) = self.store.get(seq) else {
                continue;
            };
            if rec.chain_hash != c.chain {
                continue;
            }
            if let (Some(auth), Some(share)) = (authorship_entry(&rec.sig_bundle), share_entry(w)) {
                m.insert(
                    seq,
                    PendingCosign {
                        seq,
                        batch: rec.batch,
                        auth,
                        share,
                    },
                );
            }
        }
        self.cosign_book.replace(m);
    }

    /// #282 (b): the book this node's NACK server reads (it declines a NACK over a batch this node
    /// holds a witness for).
    pub fn witness_book(&self) -> WitnessBook {
        self.witness_book.clone()
    }

    /// Use `book` (shared with this node's NACK server) as the witness book.
    pub fn set_witness_book(&mut self, book: WitnessBook) {
        self.witness_book = book;
    }

    /// #282 (b): a verified share of another member over a batch above this node's head: a witness this
    /// node may apply that batch on when it is stale here and no certificate is found.
    fn note_peer_share(&mut self, s: &Share) {
        if Some(s.pubkey) == self.own_key {
            return;
        }
        // gen15 G6 (O2): a share at this node's own head seq over ANOTHER batch (a tie: this node holds a
        // competing batch there) is kept too, so the NACK server declines a NACK over that batch; a NACK signed
        // first would bar this node from ever applying it (the enclave's refusal check)
        let anchor = self.anchor();
        let competing_at_head = s.seq == anchor
            && matches!(self.store.get(anchor), Ok(Some(r)) if r.chain_hash != s.chain_hash);
        if s.seq < anchor || (s.seq == anchor && !competing_at_head) {
            return;
        }
        let v = self.witnesses.entry(s.seq).or_default();
        if v.len() >= WITNESSES_PER_SEQ
            || v.iter()
                .any(|w| w.pubkey == s.pubkey && w.chain_hash == s.chain_hash)
        {
            return;
        }
        v.push(s.clone());
        self.witness_book.insert(s.seq, s.chain_hash);
        // the next step asks for that seq at once
        self.last_probe = None;
    }

    /// The first witness for (seq, chain) of the batch's own term.
    fn witness_for(&self, seq: u64, chain: &[u8; 32], term: u64) -> Option<Share> {
        self.witnesses
            .get(&seq)?
            .iter()
            .find(|w| w.chain_hash == *chain && w.term == term)
            .cloned()
    }

    fn drop_witness(&mut self, seq: u64, chain: &[u8; 32], pubkey: Option<&[u8; 33]>) {
        if let Some(v) = self.witnesses.get_mut(&seq) {
            v.retain(|w| !(w.chain_hash == *chain && pubkey.is_none_or(|p| w.pubkey == *p)));
            if !v.iter().any(|w| w.chain_hash == *chain) {
                self.witness_book.remove(seq, chain);
            }
            if v.is_empty() {
                self.witnesses.remove(&seq);
            }
        }
    }

    /// #282 (b): a stale batch applied on another member's share. The enclave signs this node's share
    /// as on a live apply.
    async fn apply_witnessed(
        &self,
        enclave: &dyn Enclave,
        rec: &LogRecord,
        w: &Share,
    ) -> Result<Applied, LogError> {
        let Some(entry) = share_entry(w) else {
            return Err(LogError::Enclave(LogOutcome::Refused(
                crate::log_client::rc::MALFORMED,
            )));
        };
        enclave
            .apply(&ApplyInput {
                batch: &rec.batch,
                quote_blob: &rec.quote_blob,
                market_id: rec.market_id,
                side_blobs: &rec.side_blobs,
                sig_bundle: &rec.sig_bundle,
                cert_bundle: &[],
                cert_view: Some(&w.view),
                witness: Some(&entry),
            })
            .await
    }

    /// The enclave refused a witnessed apply (not a halt). The witness is dropped when it can never
    /// serve (this node's own share -264, or it does not verify); all witnesses of the batch are dropped
    /// when this node NACKed it (-242: the residual the relay and the NACK decline are there to avoid).
    /// Each of these is an alarm. Anything else (the horizon, amnesia, a call that did not run) keeps the
    /// witness for the next step, which the loop paces.
    fn on_witness_refused(&mut self, seq: u64, chain: &[u8; 32], w: &Share, e: &LogError) {
        use crate::log_client::rc;
        let code = match e {
            LogError::Enclave(
                LogOutcome::Refused(c) | LogOutcome::Transient(c) | LogOutcome::Halted(c),
            ) => Some(*c),
            _ => None,
        };
        self.cosign_status.witness_refusals = self.cosign_status.witness_refusals.saturating_add(1);
        self.cosign_status.last_witness_refusal = code;
        match code {
            Some(c)
                if c == rc::WITNESS_SELF
                    || c == rc::BAD_SIG
                    || c == rc::MALFORMED
                    || c == rc::BAD_INPUT =>
            {
                tracing::error!(seq, code = c, "log: a witness share was refused; dropped");
                self.drop_witness(seq, chain, Some(&w.pubkey));
                self.raise(Alarm::WitnessRefused { seq, code: c });
            }
            Some(c) if c == rc::LOG_REFUSED => {
                tracing::error!(
                    seq,
                    "log: this node NACKed the batch before another member's share reached it; it is not applied here"
                );
                self.drop_witness(seq, chain, None);
                self.raise(Alarm::WitnessRefused { seq, code: c });
            }
            _ => tracing::info!(seq, "log: witnessed apply not done yet: {e}"),
        }
    }

    /// #282: this node's member key, from the operator configuration (the authorship signature of a
    /// batch this node built carries it). With it, a batch this node built before a restart of this
    /// process is still cosigned.
    pub fn set_own_key(&mut self, key: [u8; 33]) {
        self.own_key = Some(key);
    }

    /// The cosign state, for the status.
    pub fn cosign_status(&self) -> CosignStatus {
        let mut s = self.cosign_status.clone();
        s.nacks_declined = self.witness_book.declined();
        s
    }

    /// #282: whether `rec` was built by this node (its authorship signature is by this node's key).
    fn authored(&self, rec: &LogRecord) -> bool {
        let Some(k) = self.own_key else {
            return false;
        };
        authorship_entry(&rec.sig_bundle)
            .and_then(|e| e.get(..33).map(|p| p == k))
            .unwrap_or(false)
    }

    /// #282: a verified share of another member over (seq, chain). If the batch is this node's own
    /// stored batch and this node holds no share for it yet, the share is kept as the witness for the
    /// cosign ([`Follower::cosign_pending`]). The first one is used; a later one only replaces a witness
    /// the enclave did not take.
    fn note_witness(&mut self, s: &Share) {
        if self.own_shares.contains_key(&s.seq) || Some(s.pubkey) == self.own_key {
            return;
        }
        let Ok(Some(rec)) = self.store.get(s.seq) else {
            return;
        };
        if rec.chain_hash != s.chain_hash || !self.authored(&rec) {
            return;
        }
        let e = self.cosign.entry(s.seq).or_insert(CosignSeq {
            chain: s.chain_hash,
            witness: None,
            done: None,
            next: None,
        });
        if e.chain != s.chain_hash {
            *e = CosignSeq {
                chain: s.chain_hash,
                witness: None,
                done: None,
                next: None,
            };
        }
        if e.done.is_none() && e.witness.is_none() {
            e.witness = Some(s.clone());
        }
        self.sync_cosign_book();
    }

    /// #282 (W): cosign this node's own batches that have a witness: the enclave signs this node's
    /// APPLIED share against the other member's share, and that share is then handled exactly as a
    /// share from an apply: published (the record is already durable) and collected, so the
    /// certificate (the witness's share and this one) is verified at quorum and stored.
    ///
    /// The enclave's answer decides what follows:
    /// - a share: cosigned, never asked again;
    /// - -262 (this node promised never to sign the batch: it answered a member's head report with
    ///   MAY_SIGN 0 for it, and the enclave sealed that): never cosigned and never asked again. The batch certifies only with both other members' shares; if it does not, it is this
    ///   node's uncertified head and the NACK / ABANDON path retires it (an unsigned head may be
    ///   retired; a head this node signed may not, -261);
    /// - -257 / -258 (not its head, not its own): an alarm, never asked again for this batch;
    /// - -259 or a share that does not verify: that witness is dropped, the next member's share is used
    ///   (-259 also raises an alarm: the host handed the enclave its own share);
    /// - the enclave amnesic, the horizon (-260), a call that did not run: tried again after
    ///   `cert_sweep` (the batch leaving the window ends it with -262).
    pub async fn cosign_pending(&mut self, enclave: &dyn Enclave, net: &dyn Net, now: Instant) {
        self.cosign_pending_once(enclave, net, now).await;
        self.sync_cosign_book();
    }

    async fn cosign_pending_once(&mut self, enclave: &dyn Enclave, net: &dyn Net, now: Instant) {
        use crate::log_client::rc;
        let seqs: Vec<u64> = self
            .cosign
            .iter()
            .filter(|(_, c)| {
                c.done.is_none() && c.witness.is_some() && c.next.is_none_or(|t| now >= t)
            })
            .map(|(q, _)| *q)
            .collect();
        for seq in seqs {
            let Some(w) = self.cosign.get(&seq).and_then(|c| c.witness.clone()) else {
                continue;
            };
            if self.has_cert(seq) {
                // certified by the other members' shares already: no share of this node is needed
                self.cosign.remove(&seq);
                continue;
            }
            let rec = match self.store.get(seq) {
                Ok(Some(r)) if r.chain_hash == w.chain_hash => r,
                _ => {
                    self.cosign.remove(&seq);
                    continue;
                }
            };
            let (Some(auth), Some(share)) = (authorship_entry(&rec.sig_bundle), share_entry(&w))
            else {
                self.cosign.remove(&seq);
                continue;
            };
            self.cosign_status.seq = Some(seq);
            self.cosign_status.calls = self.cosign_status.calls.saturating_add(1);
            let out = enclave.cosign(&rec.batch, &auth, &share).await;
            let code = match &out {
                Ok(_) => None,
                Err(LogError::Enclave(
                    LogOutcome::Refused(c) | LogOutcome::Transient(c) | LogOutcome::Halted(c),
                )) => Some(*c),
                Err(_) => None,
            };
            if let Some(c) = code {
                self.cosign_status.last_refusal = Some(c);
            }
            let Some(entry) = self.cosign.get_mut(&seq) else {
                continue;
            };
            match out {
                Ok(mine) => {
                    entry.done = Some(0);
                    entry.witness = None;
                    self.cosign_status.cosigned = self.cosign_status.cosigned.saturating_add(1);
                    self.cosign_status.state = "cosigned";
                    self.publish_own_share(enclave, net, &rec, &w.view, &mine)
                        .await;
                }
                Err(LogError::Enclave(_)) if code == Some(rc::COSIGN_STALE) => {
                    entry.done = Some(rc::COSIGN_STALE);
                    entry.witness = None;
                    self.cosign_status.stale = self.cosign_status.stale.saturating_add(1);
                    self.cosign_status.last_stale_seq = Some(seq);
                    self.cosign_status.state = "stale";
                    tracing::warn!(
                        seq,
                        "log: this node promised (a head report with MAY_SIGN 0) never to sign its own \
                         batch before another member's share reached it: not cosigned; that share is relayed \
                         to the members, which apply the batch on it"
                    );
                    // #282 (b): at once, before the third member's NACK round can start
                    self.relay_share(net, &rec, &w, &share).await;
                }
                Err(LogError::Enclave(_))
                    if code == Some(rc::COSIGN_NOT_HEAD) || code == Some(rc::COSIGN_NOT_OWN) =>
                {
                    let c = code.unwrap_or_default();
                    entry.done = Some(c);
                    entry.witness = None;
                    self.cosign_status.state = "refused";
                    tracing::error!(
                        seq,
                        code = c,
                        "log: the enclave refused to cosign this node's batch"
                    );
                    self.raise(Alarm::CosignRefused { seq, code: c });
                }
                Err(LogError::Enclave(_))
                    if code == Some(rc::COSIGN_SELF)
                        || code == Some(rc::BAD_SIG)
                        || code == Some(rc::MALFORMED)
                        || code == Some(rc::BAD_INPUT) =>
                {
                    let c = code.unwrap_or_default();
                    entry.witness = None;
                    self.cosign_status.state = "waiting";
                    tracing::error!(seq, code = c, "log: a witness share was refused for the cosign; waiting for another member's");
                    if c == rc::COSIGN_SELF {
                        self.raise(Alarm::CosignRefused { seq, code: c });
                    }
                }
                Err(e) => {
                    entry.next = now.checked_add(self.cfg.cert_sweep);
                    self.cosign_status.state = "retrying";
                    tracing::info!(seq, "log: cosign not done yet, tried again: {e}");
                }
            }
        }
    }

    /// #282 (b): re-publish another member's share over this node's stored batch, so that a member that
    /// missed it can apply the batch on it.
    async fn relay_share(&mut self, net: &dyn Net, rec: &LogRecord, w: &Share, entry: &[u8]) {
        let durable = match self.store.put(rec) {
            Ok(d) => d,
            Err(e) => {
                tracing::error!(
                    seq = rec.seq,
                    "the relayed share's record is not durable here: {e:#}"
                );
                return;
            }
        };
        match Outgoing::applied(&durable, &w.view, entry) {
            Ok(msg) => {
                net.publish(msg).await;
                self.cosign_status.relayed = self.cosign_status.relayed.saturating_add(1);
            }
            Err(e) => tracing::error!(seq = rec.seq, "the late share cannot be relayed: {e:#}"),
        }
    }

    /// The share the enclave signed for this node's own batch: published and collected as an applied
    /// one is, from the durable record (the store hands its proof again for the stored record).
    async fn publish_own_share(
        &mut self,
        enclave: &dyn Enclave,
        net: &dyn Net,
        rec: &LogRecord,
        view: &[u8; 32],
        mine: &[u8],
    ) {
        let seq = rec.seq;
        let durable = match self.store.put(rec) {
            Ok(d) => d,
            Err(e) => {
                tracing::error!(seq, "the cosigned record is not durable here: {e:#}");
                self.raise(Alarm::StoreFailed { seq });
                return;
            }
        };
        match (
            Outgoing::applied(&durable, view, mine),
            parse_sig_entry(mine),
            durable.term(),
        ) {
            (Ok(msg), Ok((pubkey, der)), Some(term)) => {
                self.own_shares.insert(seq, (msg.clone(), None));
                net.publish(msg).await;
                self.collect(
                    enclave,
                    Share {
                        seq,
                        term,
                        chain_hash: rec.chain_hash,
                        view: *view,
                        pubkey,
                        der,
                    },
                    true,
                )
                .await;
            }
            _ => tracing::error!(
                seq,
                "the enclave's cosigned share is malformed; not published"
            ),
        }
    }

    /// This node's own position: the last seq it stored. Every window is anchored here, never to a
    /// seq a peer claimed.
    fn anchor(&self) -> u64 {
        self.store.last_seq().unwrap_or(0)
    }

    fn in_window(&self, seq: u64) -> bool {
        let a = self.anchor();
        seq > a.saturating_sub(self.cfg.window) && seq <= a.saturating_add(self.cfg.window)
    }

    /// 10d-1d F1: the highest seq S such that this node stores a certificate for EVERY stored seq up to
    /// S — the batches that are final here. None while the first stored batch has none.
    pub fn final_seq(&mut self) -> Option<u64> {
        let (Some(first), Some(last)) = (self.store.first_seq(), self.store.last_seq()) else {
            return None;
        };
        let mut n = self
            .final_seq
            .map_or(first, |f| f.saturating_add(1))
            .max(first);
        while n <= last && matches!(self.store.get_cert(n), Ok(Some(_))) {
            self.final_seq = Some(n);
            match n.checked_add(1) {
                Some(x) => n = x,
                None => break,
            }
        }
        self.final_seq
    }

    /// Whether this node stores a certificate for `seq`.
    pub fn has_cert(&self, seq: u64) -> bool {
        matches!(self.store.get_cert(seq), Ok(Some(_)))
    }

    /// 10d-1d F4: fill certificate gaps from the peers. The lowest stored seq without a certificate is
    /// left alone for `cert_sweep` (its shares are normally on their way). After that, this node asks the
    /// peers for the certificate of that seq and the ones after it, at most `MAX_CERT_SWEEP` per call, and
    /// keeps each one the enclave verifies at quorum. It stops at the first seq no peer can certify, and
    /// that seq waits another `cert_sweep`. Returns how many certificates it stored.
    pub async fn sweep_certs(
        &mut self,
        enclave: &dyn Enclave,
        net: &dyn Net,
        now: Instant,
    ) -> usize {
        const MAX_CERT_SWEEP: usize = 16;
        let Some(last) = self.store.last_seq() else {
            return 0;
        };
        let Some(first) = self.store.first_seq() else {
            return 0;
        };
        let gap = self.final_seq().map_or(first, |f| f.saturating_add(1));
        if gap > last {
            self.cert_gap = None;
            return 0;
        }
        match self.cert_gap {
            Some((s, since)) if s == gap => {
                if now.saturating_duration_since(since) < self.cfg.cert_sweep {
                    return 0;
                }
            }
            _ => {
                self.cert_gap = Some((gap, now));
                return 0;
            }
        }
        let mut stored = 0;
        let mut n = gap;
        while n <= last && stored < MAX_CERT_SWEEP {
            if !self.has_cert(n) {
                let Ok(Some(rec)) = self.store.get(n) else {
                    break;
                };
                let Some(term) = crate::log_store::batch_term(&rec.batch) else {
                    break;
                };
                let Some(cert) = self.find_cert(enclave, net, n, term, &rec.chain_hash).await
                else {
                    // no member serves one: ask them to re-send their shares, so one can form here
                    self.share_requests = self.share_requests.saturating_add(1);
                    net.publish(Outgoing::share_request(n, self.share_requests))
                        .await;
                    break;
                };
                match self.store.put_cert(n, &cert) {
                    Ok(_) => stored += 1,
                    Err(e) => {
                        tracing::error!(seq = n, "storing a fetched certificate: {e:#}");
                        break;
                    }
                }
            }
            match n.checked_add(1) {
                Some(x) => n = x,
                None => break,
            }
        }
        let after = self.final_seq().map_or(first, |f| f.saturating_add(1));
        // the seq that could not be certified waits a full period again; a filled gap starts afresh
        self.cert_gap = (after <= last).then_some((after, now));
        if stored > 0 {
            tracing::info!(stored, final_seq = ?self.final_seq, "log: certificates fetched from peers");
        }
        stored
    }

    /// Raise an alarm from outside the follower (the view compare); deduplicated like the others.
    pub fn alarm(&mut self, a: Alarm) {
        self.raise(a);
    }

    /// The view compare put this node in the minority at `seq`: its state is not the cluster's. Stop
    /// applying (sticky, as for an enclave DIVERGED) — the node re-syncs by operator action.
    ///
    /// One exception (10d-1d O-b): the odd seq is this node's own LAST stored batch and it has no
    /// certificate. That is the orphan shape (a leader cut off with one batch nobody else holds); the
    /// majority's view differs because the cluster replaced the batch, not because this node's state
    /// drifted. `step` then looks for the cluster's certified batch at that seq (`detect_orphan`) for up
    /// to `cert_sweep`, and halts as Orphaned if it finds one or as ViewMinority if not. The node applies
    /// nothing meanwhile.
    pub fn halt_view_minority(&mut self, seq: u64) {
        if self.halted.is_none() && self.store.last_seq() == Some(seq) && !self.has_cert(seq) {
            if self.odd_uncertified.is_none() {
                self.odd_uncertified = Some((seq, Instant::now()));
            }
            return;
        }
        self.raise(Alarm::ViewMinority { seq });
        self.halt(seq, crate::log_client::rc::DIVERGED);
    }

    /// S0 / D11.3: stop this node's participation for a reason found outside the follower (fenced at
    /// start, a rejoin fork proof). Sticky, like an enclave DIVERGED.
    pub fn halt_with(&mut self, a: Alarm, code: i64) {
        self.raise(a);
        let seq = self.anchor();
        self.halt(seq, code);
    }

    fn raise(&mut self, a: Alarm) {
        if self.raised.insert(a.clone()) {
            tracing::error!(alarm = ?a, "replicated log alarm");
            self.alarms.push(a);
        }
    }

    /// Alarms raised since the last call.
    pub fn take_alarms(&mut self) -> Vec<Alarm> {
        std::mem::take(&mut self.alarms)
    }

    pub fn halted(&self) -> Option<i64> {
        self.halted
    }

    /// How often the head's certificate is handed to the enclave again even when the head did not move:
    /// the enclave keeps it in memory only, so a restarted enclave learns it again within this period.
    pub const NOTE_CERT_EVERY: Duration = Duration::from_secs(20);

    /// The enclave signs a withdrawal only when its head is certified, and learns that only from a
    /// certificate it verifies itself. When this node's last stored record has a certificate, hand it to
    /// the enclave: at once for a new head, and again every `NOTE_CERT_EVERY`. `true` when it was accepted.
    pub async fn note_head_cert(&mut self, enclave: &dyn Enclave, now: Instant) -> bool {
        if self.halted.is_some() {
            return false;
        }
        let Some(last) = self.store.last_seq() else {
            return false;
        };
        if let Some((s, at)) = self.noted {
            if s == last && now.saturating_duration_since(at) < Self::NOTE_CERT_EVERY {
                return false;
            }
        }
        let Ok(Some(cert)) = self.store.get_cert(last) else {
            return false;
        };
        match enclave.note_certified(&cert.bundle).await {
            Ok(()) => {
                self.noted = Some((last, now));
                true
            }
            Err(e) => {
                tracing::debug!(
                    seq = last,
                    "log: the enclave did not take the head certificate: {e:?}"
                );
                false
            }
        }
    }

    /// 10d-1d R3: the highest seq the cluster is known to have: a member's announcement (within the
    /// window) or this node's own store.
    pub fn max_seen_seq(&self) -> Option<u64> {
        self.max_announced.max(self.store.last_seq())
    }

    /// 10d-1d O-b: the seq and term of this node's batch the cluster replaced, once detected.
    pub fn orphaned(&self) -> Option<(u64, u64)> {
        self.orphaned
    }

    #[cfg(test)]
    pub fn set_orphaned(&mut self, o: (u64, u64)) {
        self.orphaned = Some(o);
    }

    /// 10d-1d O-b, called when the enclave refused `next` as DIVERGED: is this node's last stored batch
    /// (`next` - 1) an orphan? Only if it has no certificate here AND a peer serves a different batch at
    /// that seq whose certificate the enclave verifies at quorum: two members applied the cluster's batch,
    /// so this node's never will be. A peer's record alone proves nothing (anyone can serve bytes); the
    /// certificate is the proof.
    async fn detect_orphan(&mut self, enclave: &dyn Enclave, net: &dyn Net, next: u64) {
        let Some(seq) = next.checked_sub(1) else {
            return;
        };
        if seq == 0 || self.store.last_seq() != Some(seq) || self.has_cert(seq) {
            return;
        }
        let Ok(Some(own)) = self.store.get(seq) else {
            return;
        };
        let Some(own_term) = crate::log_store::batch_term(&own.batch) else {
            return;
        };
        let mut plan = self.plan(None);
        while let Some(p) = plan.next_peer() {
            let Some(body) = self.fetch(net, FetchKind::Record, seq, p).await else {
                continue;
            };
            let Ok(theirs) = decode_record(&body) else {
                continue;
            };
            if theirs.seq != seq || theirs.chain_hash == own.chain_hash {
                continue;
            }
            let Some(term) = crate::log_store::batch_term(&theirs.batch) else {
                continue;
            };
            let Some(file) = self.fetch(net, FetchKind::Cert, seq, p).await else {
                continue;
            };
            let Ok(cert) = decode_cert(&file, seq) else {
                continue;
            };
            if enclave
                .check_applied(
                    seq,
                    term,
                    &theirs.chain_hash,
                    &cert.view,
                    &cert.bundle,
                    true,
                )
                .await
                .is_ok()
            {
                self.orphaned = Some((seq, own_term));
                self.raise(Alarm::Orphaned {
                    seq,
                    term: own_term,
                });
                return;
            }
        }
    }

    pub fn store(&self) -> &LogStore {
        &self.store
    }

    /// O-c: this node's enclave installed the certified state at `r.seq`. The store restarts at that
    /// record and certificate, and every per-seq memory of the old state goes with it; the halt is
    /// lifted (the enclave is at a certified head). Alarms raised so far stay in the history.
    pub fn reinstalled(
        &mut self,
        r: &LogRecord,
        cert: &Cert,
        peer: PeerId,
    ) -> anyhow::Result<std::path::PathBuf> {
        let aside = self.store.replace_all(r, cert)?;
        self.collector = CertCollector::new(self.cfg.quorum_shares, self.cfg.window);
        self.announced.clear();
        self.pending_certs.clear();
        self.stale_since = None;
        self.final_seq = None;
        self.cert_gap = None;
        self.orphaned = None;
        self.odd_uncertified = None;
        self.own_shares.clear();
        self.cosign.clear();
        self.sync_cosign_book();
        self.witnesses.clear();
        self.witness_book.keep_above(u64::MAX);
        self.abandon_signed = None;
        self.max_announced = None;
        self.unreachable.clear();
        self.last_probe = None;
        self.build_ok = None;
        self.build_probe = None;
        self.halted = None;
        self.uncertified_head = None;
        self.abandon_next = None;
        self.abandon.state = "idle";
        self.abandon.uncertified_seq = None;
        self.abandon.uncertified_for_ms = None;
        self.abandon.short_rounds = 0;
        self.raised.clear();
        self.raise(Alarm::Reinstalled { seq: r.seq, peer });
        Ok(aside)
    }

    /// O-c: the halts a state transfer repairs: the node's batch was orphaned or its view is in the
    /// minority (DIVERGED), or its enclave fenced itself (FENCED, a fork found at rejoin). Not a
    /// wedged producer or a builder left open: those need the enclave restarted.
    pub fn halt_is_repairable(&self) -> bool {
        use crate::log_client::rc;
        matches!(self.halted, Some(c) if c == rc::DIVERGED || c == rc::FENCED || c == rc::ERR_FENCED || c == rc::REJOIN_FORK
            || c == rc::REJOIN_SET_FORK)
    }

    /// The NACK / ABANDON state, for the status.
    pub fn abandon_status(&self) -> AbandonStatus {
        let mut a = self.abandon.clone();
        a.yielding = self.yields_leadership();
        if let Some((_, _, since)) = self.uncertified_head {
            a.uncertified_for_ms =
                Some(u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX));
        }
        a
    }

    /// The distinct NACKs from other members an ABANDON needs: n − t + 1 (n members, t the quorum).
    fn nacks_needed(&self) -> usize {
        self.members
            .len()
            .saturating_add(1)
            .saturating_sub(self.cfg.quorum_shares)
            .saturating_add(1)
    }

    /// Liveness: whether this node should stop standing for leadership (and step down if it leads).
    ///
    /// True while this node's own head batch is uncertified past `abandon_after`, PROMISED (this node's
    /// enclave reported MAY_SIGN 0 for exactly that batch, so it never signs it: the batch certifies only
    /// with both other members' shares), and the last `yield_after_short` consecutive NACK rounds over it
    /// were short (a member's enclave cannot NACK it, e.g. one restarted since). A leader in that state
    /// holds the next batch for good (the producer waits for its head's certificate); a member that does
    /// not hold the batch, once it leads, builds the seq afresh, and this node is then reinstalled past it.
    /// It never changes what any enclave signs: the election input only.
    pub fn yields_leadership(&self) -> bool {
        let Some((seq, chain, _)) = self.uncertified_head else {
            return false;
        };
        self.abandon.short_rounds >= self.cfg.yield_after_short
            && self.cosign_book.promised() == Some((seq, chain))
    }

    /// Whether this node may stand for leadership, as far as the follower knows: not halted, and not
    /// yielding over its own head batch ([`Follower::yields_leadership`]). The loop adds sync and amnesia.
    pub fn may_stand(&self) -> bool {
        self.halted.is_none() && !self.yields_leadership()
    }

    fn forget_uncertified_head(&mut self) {
        self.uncertified_head = None;
        self.abandon.short_rounds = 0;
        self.abandon_next = None;
        self.abandon.uncertified_seq = None;
        self.abandon.uncertified_for_ms = None;
        if self.abandon.state != "abandoned" {
            self.abandon.state = "idle";
        }
    }

    /// Retire this node's own uncertified head batch once it has stayed without a certificate for
    /// `abandon_after` (a tie at one seq that no live apply can break: two members hold different
    /// uncertified batches, or the third reached the seq only after both left the live window).
    ///
    /// Only this node's OWN head batch, only while the enclave head is that stored, uncertified record
    /// and the node is not halted. The other members' enclaves are asked for NACKs over it (each
    /// decides from its own head and clock; a member that holds the batch, or for which it is still
    /// live, refuses). With `n − t + 1` NACKs this node's enclave retires the batch and fences; the
    /// record is moved aside, and the node halts as fenced, which the certified state transfer repairs
    /// (to the certified parent view, or a later certified view). Whether the batch may be retired is
    /// the enclaves' decision alone; the host only times the attempt. Returns whether it retired one.
    pub async fn try_abandon(
        &mut self,
        enclave: &dyn Enclave,
        net: &dyn Net,
        now: Instant,
    ) -> bool {
        if self.halted.is_some() {
            return false;
        }
        let Ok(head) = enclave.head().await else {
            return false;
        };
        if !head.on || head.fenced || head.seq == 0 || self.store.last_seq() != Some(head.seq) {
            self.forget_uncertified_head();
            return false;
        }
        if self.has_cert(head.seq) {
            self.forget_uncertified_head();
            return false;
        }
        let Ok(Some(rec)) = self.store.get(head.seq) else {
            self.forget_uncertified_head();
            return false;
        };
        if rec.chain_hash != head.chain_hash {
            self.forget_uncertified_head();
            return false;
        }
        let since = match self.uncertified_head {
            Some((q, c, t)) if q == head.seq && c == head.chain_hash => t,
            _ => {
                self.uncertified_head = Some((head.seq, head.chain_hash, now));
                self.abandon.short_rounds = 0;
                self.abandon_next = None;
                now
            }
        };
        self.abandon.uncertified_seq = Some(head.seq);
        if now.saturating_duration_since(since) < self.cfg.abandon_after {
            self.abandon.state = "waiting";
            return false;
        }
        if self.abandon_signed == Some((head.seq, head.chain_hash))
            || self.own_shares.contains_key(&head.seq)
        {
            // #282: this node signed a share for its head batch (its own share is held for that seq, or the
            // enclave answered -261 once); its enclave never retires it, so no NACK round is asked for (O3)
            self.abandon_signed = Some((head.seq, head.chain_hash));
            self.abandon.state = "signed";
            return false;
        }
        if self.abandon_next.is_some_and(|t| now < t) {
            return false;
        }
        self.abandon_next = now.checked_add(self.cfg.abandon_retry);
        self.abandon.state = "collecting";
        self.abandon.rounds = self.abandon.rounds.saturating_add(1);
        let need = self.nacks_needed();
        self.abandon.nacks_needed = need;
        let req = NackRequest {
            batch: rec.batch.clone(),
            sig_bundle: rec.sig_bundle.clone(),
        };
        let mut nacks: Vec<Vec<u8>> = Vec::new();
        let members = self.members.clone();
        for p in members {
            if nacks.len() >= crate::log_client::NACK_MAX {
                break;
            }
            match net.nack(p, req.clone()).await {
                // only a NACK over exactly this batch is carried (the enclave checks it again)
                Ok(NackResponse::Nack(b))
                    if b.len() == crate::log_client::NACK_LEN
                        && b.get(..8) == Some(&head.seq.to_be_bytes()[..])
                        && b.get(8..40) == Some(&head.chain_hash[..]) =>
                {
                    nacks.push(b)
                }
                Ok(NackResponse::Nack(_)) => {
                    tracing::warn!(peer = %p, seq = head.seq, "log: a member's NACK names another batch; dropped");
                }
                Ok(NackResponse::Refused(c)) => {
                    tracing::info!(peer = %p, seq = head.seq, code = c, "log: a member's enclave refused a NACK");
                    self.abandon.last_refusal = Some(c);
                }
                Ok(NackResponse::None) => {}
                Err(e) => {
                    tracing::debug!(peer = %p, "log: NACK request: {e:#}");
                }
            }
        }
        self.abandon.nacks_collected = nacks.len();
        if nacks.len() < need {
            self.abandon.state = "short";
            self.abandon.short_rounds = self.abandon.short_rounds.saturating_add(1);
            tracing::warn!(
                seq = head.seq,
                nacks = nacks.len(),
                need,
                short_rounds = self.abandon.short_rounds,
                "log: this node's head batch is still uncertified; too few NACKs to retire it yet"
            );
            if self.abandon.short_rounds == self.cfg.yield_after_short && self.yields_leadership() {
                tracing::warn!(
                    seq = head.seq,
                    "log: this node's own head batch stays uncertified and short of NACKs; this node stops \
                     standing for leadership so that a member without the batch can build the seq"
                );
            }
            return false;
        }
        self.abandon.short_rounds = 0;
        let all = nacks.concat();
        match enclave.abandon(&rec.batch, &all).await {
            Ok(()) => {}
            Err(e) => {
                if let LogError::Enclave(
                    LogOutcome::Refused(c) | LogOutcome::Halted(c) | LogOutcome::Transient(c),
                ) = e
                {
                    self.abandon.last_refusal = Some(c);
                    if c == crate::log_client::rc::ABANDON_SIGNED {
                        self.abandon_signed = Some((head.seq, head.chain_hash));
                        self.abandon.state = "signed";
                        tracing::warn!(
                            seq = head.seq,
                            "log: this node signed a share for its uncertified head batch; it is never retired here (-261)"
                        );
                        return false;
                    }
                }
                self.abandon.state = "refused";
                tracing::warn!(
                    seq = head.seq,
                    "log: this node's enclave refused to retire its head batch: {e}"
                );
                return false;
            }
        }
        // the enclave retired the batch and fenced: this node no longer serves it, and its store ends
        // where the certified parent will put the enclave
        match self.store.retire_last(head.seq, &head.chain_hash) {
            Ok(aside) => {
                tracing::warn!(seq = head.seq, nacks = nacks.len(), aside = %aside.display(), "log: this node's uncertified head batch is retired; the state transfer takes the certified view")
            }
            Err(e) => {
                tracing::error!(
                    seq = head.seq,
                    "log: the retired batch could not be moved aside: {e:#}"
                );
                self.raise(Alarm::StoreFailed { seq: head.seq });
            }
        }
        self.abandon.state = "abandoned";
        self.abandon.last_abandoned_seq = Some(head.seq);
        self.abandon.last_abandoned_chain = Some(hex::encode(head.chain_hash));
        self.uncertified_head = None;
        self.abandon_next = None;
        self.abandon.uncertified_seq = None;
        self.abandon.uncertified_for_ms = None;
        self.own_shares.remove(&head.seq);
        self.halt_with(
            Alarm::Abandoned {
                seq: head.seq,
                nacks: nacks.len(),
            },
            crate::log_client::rc::FENCED,
        );
        true
    }

    fn halt(&mut self, seq: u64, code: i64) -> Step {
        self.halted = Some(code);
        self.raise(Alarm::Halted { seq, code });
        Step::Halted(code)
    }

    /// 10d-1d F4: a member asked for the APPLIED shares at `seq`. This node's own, if it signed one and
    /// did not re-send it within the last sweep period (a member cannot make it flood the network).
    pub fn share_to_resend(&mut self, seq: u64, now: Instant) -> Option<Outgoing> {
        let period = self.cfg.cert_sweep;
        let (msg, last) = self.own_shares.get_mut(&seq)?;
        if last.is_some_and(|t| now.saturating_duration_since(t) < period) {
            return None;
        }
        *last = Some(now);
        Some(msg.clone())
    }

    fn prune(&mut self) {
        let floor = self.anchor().saturating_sub(self.cfg.window);
        self.own_shares.retain(|&q, _| q > floor);
        self.cosign.retain(|&q, _| q > floor);
        self.sync_cosign_book();
        let anchor = self.anchor();
        self.witnesses.retain(|&q, _| q > anchor);
        self.witness_book.keep_above(anchor);
        self.witness_book.keep_nacked_above(floor);
        self.announced.retain(|&q, _| q > floor);
        self.pending_certs.retain(|&q, _| q > floor);
        self.raised.retain(|a| match a {
            Alarm::NonMemberSig { seq }
            | Alarm::BadRecord { seq, .. }
            | Alarm::Stale { seq, .. }
            | Alarm::CertConflict { seq }
            | Alarm::CertViewConflict { seq }
            | Alarm::BadShare { seq, .. }
            | Alarm::CosignRefused { seq, .. }
            | Alarm::WitnessRefused { seq, .. }
            | Alarm::StoreFailed { seq }
            | Alarm::StoreBehind { seq, .. }
            | Alarm::ViewPeerOdd { seq, .. }
            | Alarm::ViewSplit { seq }
            | Alarm::ViewEquivocation { seq, .. }
            | Alarm::MatcherRefused { seq, .. } => *seq > floor,
            Alarm::ProducerWedged { .. } => true,
            Alarm::ViewMinority { .. } => true,
            Alarm::Halted { .. } => true,
            Alarm::Fenced | Alarm::RejoinFork | Alarm::RejoinStuck { .. } => true,
            Alarm::Orphaned { .. } | Alarm::Abandoned { .. } => true,
            Alarm::BatchLeftOpen { .. } => true,
            Alarm::Reinstalled { .. } | Alarm::XferFailed { .. } => true,
        });
    }

    /// A message from a member peer (already gated by the transport), with a peer's APPLIED share checked
    /// in the enclave inline. The node loop uses [`Follower::on_inbound_deferred`] instead, so that a
    /// slow enclave does not hold its inbound branch.
    pub async fn on_inbound(&mut self, enclave: &dyn Enclave, m: LogInbound) {
        if let Some(u) = self.on_inbound_deferred(m) {
            let c = check_share(enclave, u).await;
            self.on_share_checked(enclave, c).await;
        }
    }

    /// A message from a member peer, handled WITHOUT an enclave call. A peer's APPLIED share within the
    /// window is returned unchecked: it reaches the collector only through [`check_share`] and
    /// [`Follower::on_share_checked`] (the collector takes a [`CheckedShare`], which only `check_share`
    /// makes), so no share is counted toward a certificate before the enclave verified it.
    pub fn on_inbound_deferred(&mut self, m: LogInbound) -> Option<UncheckedShare> {
        match m.msg {
            Parsed::Announce(a) => {
                if self.in_window(a.seq) && Some(a.seq) > self.max_announced {
                    self.max_announced = Some(a.seq);
                }
                if self.in_window(a.seq) && a.seq > self.anchor() {
                    self.announced.insert(a.seq, (a, m.author));
                }
            }
            // View reports are compared by the loop (log_view), election messages go to the election,
            // share requests are answered by the loop (it publishes), set-change proposals are held by
            // the loop for its producer.
            Parsed::View(_)
            | Parsed::Election(_)
            | Parsed::ShareRequest(_)
            | Parsed::Propose { .. }
            | Parsed::Caps { .. }
            | Parsed::CapsKind6 { .. } => {}
            Parsed::Applied(s) => {
                if self.in_window(s.seq) {
                    return Some(UncheckedShare {
                        share: s,
                        author: m.author,
                    });
                }
            }
        }
        None
    }

    /// The enclave's verdict on a peer's share ([`check_share`]): a share that did not verify raises
    /// BadShare and is dropped; a verified one is collected if it is still in the window.
    pub async fn on_share_checked(&mut self, enclave: &dyn Enclave, c: ShareCheck) {
        match c {
            ShareCheck::Bad { seq, author } => self.raise(Alarm::BadShare { seq, author }),
            ShareCheck::Verified(CheckedShare(s)) => {
                if self.in_window(s.seq) {
                    self.note_witness(&s);
                    self.note_peer_share(&s);
                    self.collect(enclave, s, false).await;
                }
            }
        }
    }

    /// Add a verified share (a peer's checked one, or this node's `own`); store the certificate once it
    /// verifies at quorum. This node's own share is the batch it applied: the seq collects for that
    /// batch even if a share for another batch at the seq arrived first (a tied or retired batch's
    /// holder re-sends its share; it must not keep the applied batch from being certified).
    async fn collect(&mut self, enclave: &dyn Enclave, s: Share, own: bool) {
        let (seq, term, chain, view) = (s.seq, s.term, s.chain_hash, s.view);
        let anchor = self.anchor();
        let outcome = if own {
            self.collector.add_own(s, anchor)
        } else {
            self.collector.add(s, anchor)
        };
        match outcome {
            ShareOutcome::Ready(bundle) => {
                if enclave
                    .check_applied(seq, term, &chain, &view, &bundle, true)
                    .await
                    .is_err()
                {
                    tracing::warn!(
                        seq,
                        "assembled APPLIED certificate did not verify at quorum"
                    );
                    return;
                }
                let cert = Cert { view, bundle };
                // a certificate is stored only beside the batch it certifies: a node that holds
                // another batch at the seq without a share of its own (#282: the author before its
                // cosign, or a catch-up) never stores the other batch's certificate as its own
                if let Ok(Some(r)) = self.store.get(seq) {
                    if r.chain_hash != chain {
                        tracing::warn!(
                            seq,
                            "a certificate for another batch than this node's at the seq; not stored"
                        );
                        self.raise(Alarm::CertConflict { seq });
                        return;
                    }
                }
                if self.store.last_seq().is_some_and(|l| seq <= l)
                    && self.store.first_seq().is_some_and(|f| seq >= f)
                {
                    if let Err(e) = self.store.put_cert(seq, &cert) {
                        tracing::error!(seq, "storing a certificate: {e:#}");
                    }
                } else {
                    self.pending_certs.insert(seq, cert);
                }
            }
            ShareOutcome::Conflict { seq } => self.raise(Alarm::CertConflict { seq }),
            ShareOutcome::ViewConflict { seq } => self.raise(Alarm::CertViewConflict { seq }),
            ShareOutcome::Pending | ShareOutcome::Duplicate | ShareOutcome::OutOfWindow => {}
        }
    }

    /// The loop says whether this node is the producing leader (it then never probes for an
    /// unannounced next seq).
    pub fn set_leading(&mut self, leading: bool) {
        self.leading = leading;
    }

    /// The loop tells the follower the election term it knows (see `term_hint`).
    pub fn set_term(&mut self, term: u64) {
        self.term_hint = Some(term);
    }

    fn reachable(&self, p: &PeerId, now: Instant) -> bool {
        self.unreachable
            .get(p)
            .is_none_or(|(until, _)| now >= *until)
    }

    /// A fetch plan over the peers not in backoff: `announcer` first.
    fn plan(&self, announcer: Option<PeerId>) -> FetchPlan<PeerId> {
        let now = Instant::now();
        let peers: Vec<PeerId> = self
            .members
            .iter()
            .filter(|p| self.reachable(p, now))
            .copied()
            .collect();
        FetchPlan::new(
            announcer.filter(|p| self.reachable(p, now)),
            &peers,
            self.cfg.max_fetch_attempts,
        )
    }

    /// One fetch, with the peer's backoff kept: a failure (timeout, dropped) puts it in backoff, any
    /// answer (a body or "none") clears it.
    async fn fetch(
        &mut self,
        net: &dyn Net,
        kind: FetchKind,
        seq: u64,
        p: PeerId,
    ) -> Option<Vec<u8>> {
        self.fetch_answer(net, kind, seq, p).await.ok().flatten()
    }

    /// [`Follower::fetch`], telling "the peer answered that it has none" (`Ok(None)`) from "the peer
    /// did not answer" (`Err`).
    async fn fetch_answer(
        &mut self,
        net: &dyn Net,
        kind: FetchKind,
        seq: u64,
        p: PeerId,
    ) -> Result<Option<Vec<u8>>, ()> {
        match net.fetch(kind, seq, p).await {
            Ok(body) => {
                self.unreachable.remove(&p);
                Ok(body)
            }
            Err(_) => {
                let next = match self.unreachable.get(&p) {
                    Some((_, d)) => d.saturating_mul(2).min(self.cfg.peer_backoff_max),
                    None => self.cfg.peer_backoff,
                };
                self.unreachable.insert(p, (Instant::now() + next, next));
                Err(())
            }
        }
    }

    /// The peers in backoff now (status, tests).
    /// A message from `p` arrived (gossip, authenticated author): it is reachable again, so its fetch
    /// backoff ends now rather than after the backoff period. Without this a member that healed from a
    /// partition stayed skipped for up to `peer_backoff_max`, and an orphan check right after the heal
    /// found no member to ask.
    pub fn heard_from(&mut self, p: PeerId) {
        self.unreachable.remove(&p);
    }

    pub fn unreachable_peers(&self) -> Vec<PeerId> {
        let now = Instant::now();
        self.unreachable
            .iter()
            .filter(|(_, (u, _))| now < *u)
            .map(|(p, _)| *p)
            .collect()
    }

    fn announcer(&self, seq: u64) -> Option<PeerId> {
        self.announced.get(&seq).map(|(_, p)| *p)
    }

    /// Decode a fetched record: against its announcement when there is one, else on its own.
    fn check_record(&self, seq: u64, body: &[u8]) -> anyhow::Result<LogRecord> {
        let r = match self.announced.get(&seq) {
            Some((a, _)) => match verify_fetched(a, body) {
                Ok(r) => r,
                // A copy of ANOTHER batch at this seq (another member's, of another term) is not the
                // announced one: it is decoded on its own and the enclave authenticates it. A copy that
                // claims the announced chain hash must match the announcement exactly.
                Err(e) => {
                    let r = decode_record(body)?;
                    anyhow::ensure!(r.chain_hash != a.chain_hash, e);
                    r
                }
            },
            None => decode_record(body)?,
        };
        anyhow::ensure!(
            r.seq == seq,
            "fetched record is seq {}, asked for {seq}",
            r.seq
        );
        Ok(r)
    }

    /// A quorum certificate for `seq` (signing `chain` and the view it carries), from what this node holds
    /// or from a peer — only one the enclave verifies at quorum.
    async fn find_cert(
        &mut self,
        enclave: &dyn Enclave,
        net: &dyn Net,
        seq: u64,
        term: u64,
        chain: &[u8; 32],
    ) -> Option<Cert> {
        if let Some(c) = self.pending_certs.get(&seq) {
            return Some(c.clone());
        }
        let mut plan = self.plan(self.announcer(seq));
        while let Some(p) = plan.next_peer() {
            let Some(file) = self.fetch(net, FetchKind::Cert, seq, p).await else {
                continue;
            };
            let Ok(cert) = decode_cert(&file, seq) else {
                continue;
            };
            if enclave
                .check_applied(seq, term, chain, &cert.view, &cert.bundle, true)
                .await
                .is_ok()
            {
                return Some(cert);
            }
        }
        None
    }

    /// The head moved past the store (a crash between apply and store): fetch the head's record from a
    /// peer and store it, so the store stays contiguous and this node can serve it.
    async fn repair_tail(&mut self, net: &dyn Net, head: &Head) -> bool {
        let mut plan = self.plan(None);
        while let Some(p) = plan.next_peer() {
            let Some(body) = self.fetch(net, FetchKind::Record, head.seq, p).await else {
                continue;
            };
            let Ok(r) = decode_record(&body) else {
                continue;
            };
            if r.seq == head.seq && r.chain_hash == head.chain_hash && self.store.put(&r).is_ok() {
                return true;
            }
        }
        false
    }

    /// 10d-1c: the leader's OWN committed batch, handled exactly as an applied one: stored first (no
    /// announcement or share before it is durable), then announced, then this node's APPLIED share
    /// published and collected. `Step::Applied` only when it was stored.
    ///
    /// #282 (W): an enclave whose commit signs no share (`out.share` empty) signs this node's share by a
    /// cosign once another member's verified share over the batch arrives ([`Follower::cosign_pending`]).
    /// The batch is registered for it here; the authorship signature also tells this node its key.
    pub async fn finish_own(
        &mut self,
        enclave: &dyn Enclave,
        net: &dyn Net,
        rec: LogRecord,
        out: Applied,
    ) -> Step {
        let (seq, chain, signs_now) = (rec.seq, rec.chain_hash, !out.share.is_empty());
        if let Some(k) = authorship_entry(&rec.sig_bundle)
            .and_then(|e| e.get(..33).and_then(|p| <[u8; 33]>::try_from(p).ok()))
        {
            if self.own_key.is_some_and(|o| o != k) {
                tracing::warn!(
                    seq,
                    "log: this node's batch is signed by another key than configured"
                );
            }
            self.own_key = Some(k);
        }
        let step = self.finish_applied(enclave, net, rec, out, None).await;
        if !signs_now && matches!(step, Step::Applied { .. }) {
            self.cosign.insert(
                seq,
                CosignSeq {
                    chain,
                    witness: None,
                    done: None,
                    next: None,
                },
            );
            self.cosign_status.state = "waiting";
            self.cosign_status.seq = Some(seq);
        }
        step
    }

    /// `caught_up`: the quorum certificate the enclave accepted in THIS apply (a STALE batch retried
    /// with a fetched certificate), stored with the record. Never one that was only fetched.
    async fn finish_applied(
        &mut self,
        enclave: &dyn Enclave,
        net: &dyn Net,
        rec: LogRecord,
        out: Applied,
        caught_up: Option<Cert>,
    ) -> Step {
        let seq = rec.seq;
        // Durable FIRST: only the proof `put` returns can be announced or signed for.
        let durable = match self.store.put(&rec) {
            Ok(d) => d,
            Err(e) => {
                tracing::error!(seq, "applied but not stored: {e:#}");
                self.raise(Alarm::StoreFailed { seq });
                return Step::Wait("store failed");
            }
        };
        net.publish(Outgoing::announce(&durable)).await;
        if let (false, Some(view)) = (out.share.is_empty(), out.view) {
            match (
                Outgoing::applied(&durable, &view, &out.share),
                parse_sig_entry(&out.share),
                durable.term(),
            ) {
                (Ok(msg), Ok((pubkey, der)), Some(term)) => {
                    self.own_shares.insert(seq, (msg.clone(), None));
                    net.publish(msg).await;
                    self.collect(
                        enclave,
                        Share {
                            seq,
                            term,
                            chain_hash: rec.chain_hash,
                            view,
                            pubkey,
                            der,
                        },
                        true,
                    )
                    .await;
                }
                _ => tracing::error!(
                    seq,
                    "the enclave's APPLIED share is malformed; not published"
                ),
            }
        }
        // after the durable `put`: a certificate is stored only beside its record
        let pending = self.pending_certs.remove(&seq);
        if let Some(cert) = caught_up.or(pending) {
            if let Err(e) = self.store.put_cert(seq, &cert) {
                tracing::error!(seq, "storing a certificate: {e:#}");
            }
        }
        if self.stale_since.is_some_and(|(q, _)| q == seq) {
            self.stale_since = None;
        }
        self.announced.remove(&seq);
        self.prune();
        Step::Applied { seq }
    }

    /// Term start (Raft §5.4 / Paxos phase 1, under the enclave's live-application window): before the
    /// producing leader of `term` begins batch n = head + 1, it learns what the members hold at n.
    ///
    /// 1. ADOPT. Every reachable member is asked for its record at n. A copy that extends this node's
    ///    head is handed to the enclave, highest batch term first (a fetched certificate is used when the
    ///    copy is older than the live window). One that applies is this node's batch at n: it was built by
    ///    an earlier leader and a member already applied it, so building a different one would split n.
    ///    The enclave signs it when it applies live, which with the holder's share certifies it.
    /// 2. CO-SIGNER. Nothing adoptable: build only when at least `quorum_shares - 1` members are known to
    ///    be at this node's head and NOT past it (each answered that it has no record at n, and serves
    ///    the record at head with this node's chain hash). Only such a member can apply the new batch
    ///    LIVE, which the enclave needs before it signs (a batch older than the window is applied only
    ///    with a certificate, and never signed). A batch built with no such member can never be
    ///    certified: the leader holds instead, and asks again every `idle_probe`.
    ///
    /// Within a term, once the gate opened, later batches go without asking, until a member announces
    /// a seq at or past the next one. The gate never picks between members' batches by anything but the
    /// enclave's answer and the signed batch term, and never by a clock: the enclave's attested clock
    /// decides what is live.
    pub async fn prepare_build(
        &mut self,
        enclave: &dyn Enclave,
        net: &dyn Net,
        term: u64,
        now: Instant,
    ) -> BuildGate {
        if self.halted.is_some() {
            return BuildGate::Hold("this node is halted");
        }
        let next_known = self
            .store
            .last_seq()
            .unwrap_or(0)
            .checked_add(1)
            .unwrap_or(u64::MAX);
        if self.build_ok.is_some_and(|(t, _)| t == term)
            && self.max_announced.is_none_or(|m| m < next_known)
        {
            return BuildGate::Go;
        }
        let head = match enclave.head().await {
            Ok(h) if h.on && !h.fenced => h,
            Ok(_) => return BuildGate::Hold("the enclave is not following the log"),
            Err(_) => return BuildGate::Hold("enclave unavailable"),
        };
        let Some(n) = head.seq.checked_add(1) else {
            return BuildGate::Hold("seq exhausted");
        };
        if let Some((t, q, at)) = self.build_probe {
            if t == term && q == n && now.saturating_duration_since(at) < self.cfg.idle_probe {
                return BuildGate::Hold("waiting to ask the members again");
            }
        }
        self.build_probe = Some((term, n, now));

        // 1. adopt
        let peers: Vec<PeerId> = self
            .members
            .iter()
            .filter(|p| self.reachable(p, now))
            .copied()
            .collect();
        let mut copies: Vec<LogRecord> = Vec::new();
        let mut free: Vec<PeerId> = Vec::new();
        for p in peers {
            match self.fetch_answer(net, FetchKind::Record, n, p).await {
                Ok(Some(body)) => {
                    if let Ok(r) = decode_record(&body) {
                        if r.seq == n && !copies.iter().any(|c| c.chain_hash == r.chain_hash) {
                            copies.push(r);
                        }
                    }
                }
                Ok(None) => free.push(p),
                Err(()) => {}
            }
        }
        copies.sort_by(|a, b| {
            crate::log_store::batch_term(&b.batch).cmp(&crate::log_store::batch_term(&a.batch))
        });
        for rec in copies {
            // a batch that does not extend this node's head would fence it (a fork): not adoptable
            if crate::log_store::batch_prev(&rec.batch) != Some(head.chain_hash) {
                continue;
            }
            let mut cert = self.pending_certs.get(&n).cloned();
            let mut outcome = self.apply(enclave, &rec, cert.as_ref()).await;
            let mut fetched = false;
            if matches!(outcome, Err(LogError::Enclave(LogOutcome::Transient(c))) if needs_cert(c))
                && cert.is_none()
            {
                if let Some(t) = crate::log_store::batch_term(&rec.batch) {
                    cert = self.find_cert(enclave, net, n, t, &rec.chain_hash).await;
                }
                if cert.is_some() {
                    outcome = self.apply(enclave, &rec, cert.as_ref()).await;
                    fetched = true;
                }
            }
            // #282 (b): stale, no certificate: on another member's share over it
            if matches!(outcome, Err(LogError::Enclave(LogOutcome::Transient(c))) if c == crate::log_client::rc::STALE)
                && cert.is_none()
            {
                if let Some(w) = crate::log_store::batch_term(&rec.batch)
                    .and_then(|t| self.witness_for(n, &rec.chain_hash, t))
                {
                    outcome = self.apply_witnessed(enclave, &rec, &w).await;
                    match &outcome {
                        Ok(_) => {
                            self.cosign_status.witnessed =
                                self.cosign_status.witnessed.saturating_add(1);
                        }
                        Err(e @ LogError::Enclave(LogOutcome::Halted(_))) => {
                            tracing::warn!(seq = n, "witnessed apply: {e}")
                        }
                        Err(e) => {
                            self.on_witness_refused(n, &rec.chain_hash, &w, e);
                            continue;
                        }
                    }
                }
            }
            match outcome {
                Ok(applied) => {
                    let caught_up = if fetched { cert } else { None };
                    tracing::info!(
                        seq = n,
                        term,
                        batch_term = ?crate::log_store::batch_term(&rec.batch),
                        "log producer: adopted a member's batch at the next seq before building"
                    );
                    self.build_probe = None;
                    return match self
                        .finish_applied(enclave, net, rec, applied, caught_up)
                        .await
                    {
                        Step::Applied { seq } => BuildGate::Adopted { seq },
                        _ => BuildGate::Hold("an adopted batch could not be stored"),
                    };
                }
                Err(LogError::Enclave(LogOutcome::Halted(c))) => {
                    self.halt(n, c);
                    return BuildGate::Hold("this node is halted");
                }
                Err(LogError::Enclave(LogOutcome::Off)) => {
                    return BuildGate::Hold("the enclave is not following the log")
                }
                Err(LogError::Enclave(LogOutcome::Ok | LogOutcome::AlreadyApplied)) => {
                    return BuildGate::Hold("the head moved")
                }
                Err(LogError::Enclave(LogOutcome::NotRun)) => {
                    return BuildGate::Hold("enclave unavailable")
                }
                // refused, stale, a deposed term, a bad signature or blob: not adoptable
                Err(LogError::Enclave(_)) => continue,
                Err(_) => return BuildGate::Hold("enclave unavailable"),
            }
        }

        // 2. a co-signer at this node's head
        let need = self.cfg.quorum_shares.saturating_sub(1);
        let mut cosigners = 0usize;
        for p in free {
            if cosigners >= need {
                break;
            }
            if head.seq == 0 {
                cosigners += 1;
                continue;
            }
            if let Some(body) = self.fetch(net, FetchKind::Record, head.seq, p).await {
                if decode_record(&body)
                    .is_ok_and(|r| r.seq == head.seq && r.chain_hash == head.chain_hash)
                {
                    cosigners += 1;
                }
            }
        }
        if cosigners >= need {
            self.build_ok = Some((term, n));
            self.build_probe = None;
            return BuildGate::Go;
        }
        BuildGate::Hold("no member is at this node's head to co-sign the next batch")
    }

    /// Try to apply the next seq once.
    pub async fn step(&mut self, enclave: &dyn Enclave, net: &dyn Net, now: Instant) -> Step {
        if let Some(code) = self.halted {
            return Step::Halted(code);
        }
        self.cosign_pending(enclave, net, now).await;
        if let Some((seq, since)) = self.odd_uncertified {
            let Some(next) = seq.checked_add(1) else {
                self.odd_uncertified = None;
                self.raise(Alarm::ViewMinority { seq });
                return self.halt(seq, crate::log_client::rc::DIVERGED);
            };
            self.detect_orphan(enclave, net, next).await;
            if self.orphaned.is_some() {
                self.odd_uncertified = None;
                return self.halt(seq, crate::log_client::rc::DIVERGED);
            }
            if now.saturating_duration_since(since) >= self.cfg.cert_sweep {
                self.odd_uncertified = None;
                if !self.own_shares.contains_key(&seq) {
                    // gen15 G6 (O1): this node never signed its odd head batch (under #282 W a commit signs no
                    // share), so the majority's batch may itself be uncertified: no sticky halt. The NACK /
                    // ABANDON path retires the head if the enclaves allow it, and the certified state transfer
                    // takes the node on once a certificate exists (detect_orphan again on the next odd view)
                    tracing::warn!(
                        seq,
                        "log: this node's unsigned head batch is in the view minority with no certificate yet; \
                         not halting: the NACK / ABANDON path or a later certificate resolves it"
                    );
                    return Step::Wait("view odd at an unsigned own seq: waiting for NACK/ABANDON or a certificate");
                }
                self.raise(Alarm::ViewMinority { seq });
                return self.halt(seq, crate::log_client::rc::DIVERGED);
            }
            return Step::Wait(
                "view odd at an uncertified own seq: looking for the cluster's certificate",
            );
        }
        let head = match enclave.head().await {
            Ok(h) => h,
            Err(_) => return Step::Wait("enclave unavailable"),
        };
        if !head.on {
            return Step::Off;
        }
        if head.fenced {
            return self.halt(head.seq, crate::log_client::rc::FENCED);
        }
        let stored = self.store.last_seq();
        if head.seq > 0
            && stored.is_none_or(|l| l < head.seq)
            && !self.repair_tail(net, &head).await
        {
            self.raise(Alarm::StoreBehind {
                seq: head.seq,
                stored,
            });
            return Step::Wait("the store is behind the enclave head");
        }
        let Some(n) = head.seq.checked_add(1) else {
            return Step::Wait("seq exhausted");
        };

        // Ask for n only if a member announced it; else at most every `idle_probe` (an announcement
        // can be lost), and never on the producing leader. Asking every round costs a full transport
        // timeout per round when a member is down, and the loop is one task (the producer waits).
        if self.max_announced.is_none_or(|m| m < n) {
            if self.leading
                || self
                    .last_probe
                    .is_some_and(|t| now.saturating_duration_since(t) < self.cfg.idle_probe)
            {
                return Step::Idle;
            }
            self.last_probe = Some(now);
        }
        let mut plan = self.plan(self.announcer(n));
        let mut any_copy = false;
        let mut only_bad_sig = true;
        let mut last_code = 0i64;
        let pending_cert: Option<Cert> = self.pending_certs.get(&n).cloned();
        // Term preference (Raft: an uncommitted entry of a higher term supersedes one of a lower term).
        // When the first copy fetched is of a lower term than the one this node knows, the other members
        // are asked too, and the copies are tried highest batch term first. The term is the batch
        // header's: it is under the chain hash the members signed, so the enclave refuses (BAD_SIG) a
        // copy whose term was changed, and the next copy is tried. Only the order changes; every copy
        // still goes through the enclave, which alone decides what applies.
        let mut copies = self.term_ordered_copies(net, &mut plan, n).await;
        // a chain hash the enclave answered STALE for this step (no certificate found for it): another
        // member's copy of it is the same batch and gets the same answer
        let mut stale_chains: HashSet<[u8; 32]> = HashSet::new();
        let mut stale = false;
        let mut horizon = false;
        // a copy this node's enclave refused because it NACKed that exact batch
        let mut refused_nacked = false;
        let mut cert: Option<Cert> = pending_cert.clone();
        // the chain hash a certificate in `cert` was fetched for (None: the pending one, or none)
        let mut cert_chain: Option<[u8; 32]> = None;
        loop {
            let (_p, body) = match copies.pop_front() {
                Some(c) => c,
                None => match plan.next_peer() {
                    Some(p) => match self.fetch(net, FetchKind::Record, n, p).await {
                        Some(b) => (p, b),
                        None => continue,
                    },
                    None => break,
                },
            };
            any_copy = true;
            let rec = match self.check_record(n, &body) {
                Ok(r) => r,
                Err(_) => {
                    only_bad_sig = false;
                    last_code = crate::log_client::rc::MALFORMED;
                    continue;
                }
            };
            if stale_chains.contains(&rec.chain_hash) {
                continue;
            }
            // a certificate fetched for another batch at n is not this one's
            if cert_chain.is_some_and(|c| c != rec.chain_hash) {
                cert = pending_cert.clone();
                cert_chain = None;
            }
            let mut outcome = self.apply(enclave, &rec, cert.as_ref()).await;
            // this copy was STALE without a certificate and the enclave applied it WITH the fetched one:
            // the enclave accepted that certificate at quorum in this very apply
            let mut retried_with_fetched = false;
            if matches!(outcome, Err(LogError::Enclave(LogOutcome::Transient(c))) if needs_cert(c))
                && cert.is_none()
            {
                // A certificate is over seq ‖ term ‖ chain hash ‖ view; the term is the batch header's.
                if let Some(term) = crate::log_store::batch_term(&rec.batch) {
                    cert = self.find_cert(enclave, net, n, term, &rec.chain_hash).await;
                }
                if cert.is_some() {
                    cert_chain = Some(rec.chain_hash);
                    outcome = self.apply(enclave, &rec, cert.as_ref()).await;
                    retried_with_fetched = true;
                }
            }
            // #282 (b): stale and no certificate anywhere: applied on the first verified share of
            // another member over this exact batch (never this node's own), and signed
            if matches!(outcome, Err(LogError::Enclave(LogOutcome::Transient(c))) if c == crate::log_client::rc::STALE)
                && cert.is_none()
            {
                if let Some(w) = crate::log_store::batch_term(&rec.batch)
                    .and_then(|t| self.witness_for(n, &rec.chain_hash, t))
                {
                    outcome = self.apply_witnessed(enclave, &rec, &w).await;
                    match &outcome {
                        Ok(_) => {
                            self.cosign_status.witnessed =
                                self.cosign_status.witnessed.saturating_add(1);
                            tracing::info!(
                                seq = n,
                                "log: a stale batch applied on another member's share"
                            );
                        }
                        Err(LogError::Enclave(LogOutcome::Halted(_))) => {}
                        Err(e) => {
                            self.on_witness_refused(n, &rec.chain_hash, &w, e);
                            stale = true;
                            stale_chains.insert(rec.chain_hash);
                            only_bad_sig = false;
                            last_code = crate::log_client::rc::STALE;
                            continue;
                        }
                    }
                }
            }
            match outcome {
                Ok(applied) => {
                    // catching up: the next seq is asked for at once, announced or not
                    self.last_probe = None;
                    // store the catch-up certificate only when THIS apply accepted it; a failed apply
                    // never reaches here, so a certificate it was handed is dropped with it
                    let caught_up = if retried_with_fetched { cert } else { None };
                    return self
                        .finish_applied(enclave, net, rec, applied, caught_up)
                        .await;
                }
                Err(LogError::Enclave(o)) => match o {
                    LogOutcome::Ok | LogOutcome::AlreadyApplied => {
                        return Step::Wait("the head moved")
                    }
                    LogOutcome::Transient(c) if c == crate::log_client::rc::BAD_SIG => {
                        last_code = c;
                        continue;
                    }
                    LogOutcome::Transient(c) if c == crate::log_client::rc::BAD_BLOB => {
                        only_bad_sig = false;
                        last_code = c;
                        continue;
                    }
                    LogOutcome::Transient(c) if needs_cert(c) => {
                        // another member may hold a different batch at n that has a certificate
                        // (-260: this node's signing horizon refuses a live apply; a certificate
                        // catches it up)
                        stale = true;
                        horizon |= c == crate::log_client::rc::HORIZON;
                        stale_chains.insert(rec.chain_hash);
                        only_bad_sig = false;
                        last_code = c;
                        continue;
                    }
                    LogOutcome::Transient(_) => return Step::Wait("transient"),
                    LogOutcome::Halted(c) => {
                        if c == crate::log_client::rc::DIVERGED {
                            self.detect_orphan(enclave, net, n).await;
                        }
                        return self.halt(n, c);
                    }
                    LogOutcome::Off => return Step::Off,
                    LogOutcome::NotRun => return Step::Wait("enclave unavailable"),
                    LogOutcome::Refused(c) if c == crate::log_client::rc::LOG_REFUSED => {
                        refused_nacked = true;
                        // #282 (b): a witness held for a batch this node NACKed can never serve
                        if let Some(w) = crate::log_store::batch_term(&rec.batch)
                            .and_then(|t| self.witness_for(n, &rec.chain_hash, t))
                        {
                            self.on_witness_refused(n, &rec.chain_hash, &w, &LogError::Enclave(o));
                        }
                        continue;
                    }
                    LogOutcome::Refused(c) => {
                        only_bad_sig = false;
                        last_code = c;
                        continue;
                    }
                },
                Err(_) => return Step::Wait("enclave unavailable"),
            }
        }
        if stale {
            let since = match self.stale_since {
                Some((q, t)) if q == n => t,
                _ => {
                    self.stale_since = Some((n, now));
                    now
                }
            };
            let waited = now.saturating_duration_since(since);
            if waited >= self.cfg.stale_alarm_after {
                self.raise(Alarm::Stale {
                    seq: n,
                    secs: self.cfg.stale_alarm_after.as_secs(),
                });
            }
            if horizon {
                return Step::Wait("inside the signing horizon: no quorum certificate yet");
            }
            return Step::Wait("stale: no quorum certificate yet");
        }
        if refused_nacked && last_code == 0 {
            // every copy was a batch this node NACKed (it never applies one): the cluster's next batch
            // at n has not reached this node yet
            return Step::Wait("only a retired batch at the next seq");
        }
        if !any_copy {
            return Step::Idle;
        }
        if only_bad_sig {
            self.raise(Alarm::NonMemberSig { seq: n });
        } else {
            self.raise(Alarm::BadRecord {
                seq: n,
                code: last_code,
            });
        }
        Step::Wait("no usable copy of the next record")
    }

    /// The copies of record `n` to try first, highest batch term first (see `step`). With no known term,
    /// or when the first decodable copy is of the known term or above, this is that one copy (the same
    /// single fetch as without the rule). Otherwise the remaining members in `plan` are asked until a copy
    /// of the known term or above is found. Undecodable copies go last; `check_record` sorts them out.
    async fn term_ordered_copies(
        &mut self,
        net: &dyn Net,
        plan: &mut FetchPlan<PeerId>,
        n: u64,
    ) -> std::collections::VecDeque<(PeerId, Vec<u8>)> {
        let mut got: Vec<(PeerId, Vec<u8>, Option<u64>)> = Vec::new();
        while let Some(p) = plan.next_peer() {
            let Some(body) = self.fetch(net, FetchKind::Record, n, p).await else {
                continue;
            };
            let term = self
                .check_record(n, &body)
                .ok()
                .and_then(|r| crate::log_store::batch_term(&r.batch));
            let enough = match (self.term_hint, term) {
                (None, Some(_)) => true,
                (Some(h), Some(t)) => t >= h,
                (_, None) => false,
            };
            got.push((p, body, term));
            if enough {
                break;
            }
        }
        // stable: equal terms keep the fetch order (the announcer first)
        got.sort_by(|a, b| b.2.cmp(&a.2));
        got.into_iter().map(|(p, b, _)| (p, b)).collect()
    }

    async fn apply(
        &self,
        enclave: &dyn Enclave,
        rec: &LogRecord,
        cert: Option<&Cert>,
    ) -> Result<Applied, LogError> {
        enclave
            .apply(&ApplyInput {
                batch: &rec.batch,
                quote_blob: &rec.quote_blob,
                market_id: rec.market_id,
                side_blobs: &rec.side_blobs,
                sig_bundle: &rec.sig_bundle,
                cert_bundle: cert.map_or(&[][..], |c| &c.bundle),
                cert_view: cert.map(|c| &c.view),
                witness: None,
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log_client::rc;
    use crate::log_store::encode_record;
    use crate::log_wire::LogGossip;
    use sha2::{Digest, Sha256};
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::Mutex;

    /// A batch-shaped body: the enclave's header length (108), a seq marker, the term 7 at byte 100.
    const TERM: u64 = 7;
    fn batch(seq: u64) -> Vec<u8> {
        let mut b = vec![0u8; 108];
        b[0] = 1;
        b[1] = 2;
        b[2] = seq as u8;
        b[100..108].copy_from_slice(&TERM.to_be_bytes());
        b
    }

    fn rec(seq: u64) -> LogRecord {
        LogRecord {
            seq,
            chain_hash: [seq as u8; 32],
            market_id: 0,
            batch: batch(seq),
            quote_blob: vec![9; 40],
            side_blobs: vec![],
            sig_bundle: vec![7; 72],
        }
    }

    fn file(seq: u64) -> Vec<u8> {
        encode_record(&rec(seq)).unwrap()
    }

    fn share_entry(k: u8) -> Vec<u8> {
        let mut v = vec![0x02];
        v.extend([k; 32]);
        v.push(8);
        v.extend([0x30; 8]);
        v
    }

    /// The post-batch view every fake enclave reports (10d (a)).
    const VIEW: [u8; 32] = [0x5e; 32];

    fn share(seq: u64, k: u8) -> Share {
        let (pubkey, der) = parse_sig_entry(&share_entry(k)).unwrap();
        Share {
            seq,
            term: TERM,
            chain_hash: [seq as u8; 32],
            view: VIEW,
            pubkey,
            der,
        }
    }

    type ApplyRule = Box<dyn Fn(u64, &ApplyInput<'_>) -> Result<Vec<u8>, i64> + Send + Sync>;

    /// The enclave: applies record `head+1` per `rule`, advancing its head on success.
    struct FakeEnclave {
        head: Mutex<Head>,
        rule: ApplyRule,
        /// Bundles `check_applied` accepts (any `quorum`).
        good: Mutex<HashSet<Vec<u8>>>,
        applies: Mutex<Vec<(u64, Vec<u8>)>>,
        /// The certificate view handed to each apply (10d (a)).
        cert_views: Mutex<Vec<Option<[u8; 32]>>>,
        /// What apply reports as this node's view (`None`: the enclave could not compute it).
        own_view: Mutex<Option<[u8; 32]>>,
        checks: Mutex<usize>,
        /// The term of every check_applied call (D11.2: it must be the batch header's).
        terms: Mutex<Vec<u64>>,
        /// The view of every check_applied call (10d (a): the share's or the certificate's).
        views: Mutex<Vec<[u8; 32]>>,
        /// Every bundle handed to note_certified.
        notes: Mutex<Vec<Vec<u8>>>,
    }

    impl FakeEnclave {
        fn new(rule: ApplyRule) -> Self {
            Self {
                head: Mutex::new(Head {
                    seq: 0,
                    t_batch: 0,
                    chain_hash: [0; 32],
                    term: 0,
                    fenced: false,
                    on: true,
                }),
                rule,
                good: Mutex::new(HashSet::new()),
                applies: Mutex::new(vec![]),
                cert_views: Mutex::new(vec![]),
                own_view: Mutex::new(Some(VIEW)),
                checks: Mutex::new(0),
                terms: Mutex::new(vec![]),
                views: Mutex::new(vec![]),
                notes: Mutex::new(vec![]),
            }
        }
        fn ok() -> Self {
            Self::new(Box::new(|_, _| Ok(share_entry(0xaa))))
        }
    }

    #[async_trait]
    impl Enclave for FakeEnclave {
        async fn note_certified(&self, bundle: &[u8]) -> Result<(), LogError> {
            self.notes.lock().unwrap().push(bundle.to_vec());
            Ok(())
        }
        async fn head(&self) -> Result<Head, LogError> {
            Ok(self.head.lock().unwrap().clone())
        }
        async fn view(&self) -> Result<crate::log_client::View, LogError> {
            let h = self.head.lock().unwrap().clone();
            Ok(crate::log_client::View {
                seq: h.seq,
                chain_hash: h.chain_hash,
                digest: [0; 32],
            })
        }
        async fn apply(&self, i: &ApplyInput<'_>) -> Result<Applied, LogError> {
            let next = self.head.lock().unwrap().seq + 1;
            self.applies
                .lock()
                .unwrap()
                .push((next, i.cert_bundle.to_vec()));
            self.cert_views.lock().unwrap().push(i.cert_view.copied());
            match (self.rule)(next, i) {
                Ok(s) => {
                    let mut h = self.head.lock().unwrap();
                    h.seq = next;
                    h.chain_hash = [next as u8; 32];
                    Ok(Applied {
                        share: s,
                        view: *self.own_view.lock().unwrap(),
                    })
                }
                Err(c) => Err(LogError::Enclave(LogOutcome::from_rc(c))),
            }
        }
        async fn check_applied(
            &self,
            _: u64,
            term: u64,
            _: &[u8; 32],
            view: &[u8; 32],
            b: &[u8],
            _: bool,
        ) -> Result<(), LogError> {
            *self.checks.lock().unwrap() += 1;
            self.terms.lock().unwrap().push(term);
            self.views.lock().unwrap().push(*view);
            if self.good.lock().unwrap().contains(b) {
                Ok(())
            } else {
                Err(LogError::Enclave(LogOutcome::from_rc(rc::BAD_SIG)))
            }
        }
    }

    /// The network: what each peer serves, every fetch made, and every publish (with whether the record
    /// was already on disk at that moment).
    struct FakeNet {
        serves: HashMap<(FetchKind, u64, PeerId), Vec<u8>>,
        fetches: Mutex<Vec<(FetchKind, u64, PeerId)>>,
        published: Mutex<Vec<(LogGossip, bool)>>,
        dir: PathBuf,
        /// Peers whose every fetch fails (a transport timeout).
        down: HashSet<PeerId>,
    }

    impl FakeNet {
        fn new(dir: &std::path::Path) -> Self {
            Self {
                serves: HashMap::new(),
                fetches: Mutex::new(vec![]),
                published: Mutex::new(vec![]),
                dir: dir.into(),
                down: HashSet::new(),
            }
        }
        fn down(mut self, p: PeerId) -> Self {
            self.down.insert(p);
            self
        }
        fn fetches_to(&self, p: PeerId) -> usize {
            self.fetches
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, _, q)| *q == p)
                .count()
        }
        fn serve(mut self, kind: FetchKind, seq: u64, p: PeerId, body: Vec<u8>) -> Self {
            self.serves.insert((kind, seq, p), body);
            self
        }
        fn record_fetches(&self, seq: u64) -> Vec<PeerId> {
            self.fetches
                .lock()
                .unwrap()
                .iter()
                .filter(|f| f.0 == FetchKind::Record && f.1 == seq)
                .map(|f| f.2)
                .collect()
        }
    }

    #[async_trait]
    impl Net for FakeNet {
        async fn fetch(
            &self,
            kind: FetchKind,
            seq: u64,
            peer: PeerId,
        ) -> anyhow::Result<Option<Vec<u8>>> {
            self.fetches.lock().unwrap().push((kind, seq, peer));
            if self.down.contains(&peer) {
                anyhow::bail!("fetch timed out");
            }
            Ok(self.serves.get(&(kind, seq, peer)).cloned())
        }
        async fn publish(&self, out: Outgoing) {
            let seq = match out.gossip() {
                LogGossip::Announce { seq, .. }
                | LogGossip::Applied { seq, .. }
                | LogGossip::View { seq, .. }
                | LogGossip::ShareRequest { seq, .. } => *seq,
                _ => return,
            };
            let on_disk = self.dir.join(format!("{seq:020}.rec")).exists();
            self.published
                .lock()
                .unwrap()
                .push((out.gossip().clone(), on_disk));
        }
    }

    struct Setup {
        _d: tempfile::TempDir,
        f: Follower,
        peers: Vec<PeerId>,
    }

    /// A rejoin fork over the signer set is repaired by a state transfer; one over the allowlist is
    /// not (the allowlist does not travel with a transfer): it stays halted for an operator.
    #[test]
    fn an_allowlist_fork_at_rejoin_halts_and_is_not_repaired_by_a_transfer() {
        for (code, repairable) in [
            (rc::REJOIN_FORK, true),
            (rc::REJOIN_SET_FORK, true),
            (rc::REJOIN_ALLOW_FORK, false),
        ] {
            let mut s = setup(FollowerCfg::default());
            s.f.halt_with(Alarm::RejoinFork, code);
            assert_eq!(s.f.halted(), Some(code));
            assert_eq!(s.f.halt_is_repairable(), repairable, "code {code}");
        }
    }

    fn setup(cfg: FollowerCfg) -> Setup {
        let d = tempfile::tempdir().unwrap();
        let peers = vec![PeerId::random(), PeerId::random()];
        let f = Follower::new(cfg, peers.clone(), LogStore::open(d.path()).unwrap());
        Setup { _d: d, f, peers }
    }

    fn dir(s: &Setup) -> &std::path::Path {
        s._d.path()
    }

    fn announce(seq: u64) -> Parsed {
        let body = file(seq);
        Parsed::Announce(Announce {
            seq,
            chain_hash: [seq as u8; 32],
            record_len: body.len(),
            record_sha256: Sha256::digest(&body).into(),
        })
    }

    #[tokio::test]
    async fn applies_in_order_and_stores_before_it_announces_or_signs() {
        let mut s = setup(FollowerCfg::default());
        let (a, b) = (s.peers[0], s.peers[1]);
        let net = FakeNet::new(dir(&s))
            .serve(FetchKind::Record, 1, a, file(1))
            .serve(FetchKind::Record, 2, b, file(2));
        let e = FakeEnclave::ok();
        let now = Instant::now();
        assert_eq!(s.f.step(&e, &net, now).await, Step::Applied { seq: 1 });
        assert_eq!(s.f.step(&e, &net, now).await, Step::Applied { seq: 2 });
        assert_eq!(s.f.step(&e, &net, now).await, Step::Idle);
        assert_eq!(s.f.store().last_seq(), Some(2));
        assert_eq!(s.f.store().get(2).unwrap().unwrap(), rec(2));
        let p = net.published.lock().unwrap();
        // Per seq: an announcement, then this node's APPLIED share; each only once the record was on disk.
        assert_eq!(p.len(), 4);
        assert!(matches!(p[0].0, LogGossip::Announce { seq: 1, .. }));
        assert!(matches!(
            &p[1].0,
            LogGossip::Applied {
                seq: 1,
                term: TERM,
                view,
                ..
            } if *view == hex::encode(VIEW)
        ));
        assert!(
            p.iter().all(|(_, on_disk)| *on_disk),
            "published before the record was durable"
        );
        assert!(s.f.take_alarms().is_empty());
    }

    #[tokio::test]
    async fn without_its_own_view_a_node_publishes_no_applied_share() {
        let mut s = setup(FollowerCfg::default());
        let net = FakeNet::new(dir(&s)).serve(FetchKind::Record, 1, s.peers[0], file(1));
        let e = FakeEnclave::ok();
        *e.own_view.lock().unwrap() = None;
        assert_eq!(
            s.f.step(&e, &net, Instant::now()).await,
            Step::Applied { seq: 1 }
        );
        let p = net.published.lock().unwrap();
        assert!(matches!(p[0].0, LogGossip::Announce { seq: 1, .. }));
        assert!(
            !p.iter()
                .any(|(g, _)| matches!(g, LogGossip::Applied { .. })),
            "a share is over a view: no view, no share"
        );
    }

    #[tokio::test]
    async fn shares_over_another_view_raise_an_alarm_and_the_agreeing_quorum_still_certifies() {
        let (mut s, e) = applied_one(true).await;
        let (a, b) = (s.peers[0], s.peers[1]);
        let mut odd = share(1, 0xa1);
        odd.view = [0xbd; 32];
        // the odd share verifies on its own (its member did sign that view), so it reaches the collector
        e.good.lock().unwrap().insert(bundle(&[0xa1], 1));
        s.f.on_inbound(
            &e,
            LogInbound {
                author: a,
                msg: Parsed::Applied(odd),
            },
        )
        .await;
        s.f.on_inbound(
            &e,
            LogInbound {
                author: b,
                msg: Parsed::Applied(share(1, 0xb1)),
            },
        )
        .await;
        assert_eq!(s.f.take_alarms(), vec![Alarm::CertViewConflict { seq: 1 }]);
        assert_eq!(
            s.f.store().get_cert(1).unwrap(),
            None::<Cert>,
            "two members over two views are no quorum"
        );
    }

    #[tokio::test]
    async fn a_record_that_does_not_match_its_announcement_is_not_applied() {
        let mut s = setup(FollowerCfg::default());
        let a = s.peers[0];
        let mut forged = rec(1);
        forged.batch = vec![6, 6, 6];
        let net =
            FakeNet::new(dir(&s)).serve(FetchKind::Record, 1, a, encode_record(&forged).unwrap());
        let e = FakeEnclave::ok();
        s.f.on_inbound(
            &e,
            LogInbound {
                author: a,
                msg: announce(1),
            },
        )
        .await;
        assert_eq!(
            s.f.step(&e, &net, Instant::now()).await,
            Step::Wait("no usable copy of the next record")
        );
        assert!(
            e.applies.lock().unwrap().is_empty(),
            "the enclave saw a record its announcement does not match"
        );
        assert_eq!(
            s.f.take_alarms(),
            vec![Alarm::BadRecord {
                seq: 1,
                code: rc::MALFORMED
            }]
        );
    }

    #[tokio::test]
    async fn bad_sig_from_every_peer_is_bounded_and_raises_the_non_member_alarm_once() {
        // probing every step (no announcement in this test): the probe gate has its own tests
        let mut s = setup(FollowerCfg {
            idle_probe: Duration::ZERO,
            ..FollowerCfg::default()
        });
        let (a, b) = (s.peers[0], s.peers[1]);
        let net = FakeNet::new(dir(&s))
            .serve(FetchKind::Record, 1, a, file(1))
            .serve(FetchKind::Record, 1, b, file(1));
        let e = FakeEnclave::new(Box::new(|_, _| Err(rc::BAD_SIG)));
        let now = Instant::now();
        for _ in 0..3 {
            assert_eq!(
                s.f.step(&e, &net, now).await,
                Step::Wait("no usable copy of the next record")
            );
        }
        // Each step asks each peer once — never the same peer twice in one step.
        assert_eq!(net.record_fetches(1).len(), 6);
        assert_eq!(s.f.take_alarms(), vec![Alarm::NonMemberSig { seq: 1 }]);
        assert_eq!(s.f.store().last_seq(), None);
    }

    #[tokio::test]
    async fn bad_sig_from_one_peer_falls_through_to_a_good_copy() {
        let mut s = setup(FollowerCfg::default());
        let (a, b) = (s.peers[0], s.peers[1]);
        let mut wrong = rec(1);
        wrong.sig_bundle = vec![1; 72];
        let net = FakeNet::new(dir(&s))
            .serve(FetchKind::Record, 1, a, encode_record(&wrong).unwrap())
            .serve(FetchKind::Record, 1, b, file(1));
        let e = FakeEnclave::new(Box::new(|_, i| {
            if i.sig_bundle == [7; 72] {
                Ok(vec![])
            } else {
                Err(rc::BAD_SIG)
            }
        }));
        assert_eq!(
            s.f.step(&e, &net, Instant::now()).await,
            Step::Applied { seq: 1 }
        );
        assert!(s.f.take_alarms().is_empty());
        // No share signed (empty) → only the announcement goes out.
        assert_eq!(net.published.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_mix_of_failures_is_a_bad_record_alarm_not_a_forgery_alarm() {
        let mut s = setup(FollowerCfg::default());
        let (a, b) = (s.peers[0], s.peers[1]);
        let net = FakeNet::new(dir(&s))
            .serve(FetchKind::Record, 1, a, file(1))
            .serve(FetchKind::Record, 1, b, file(1));
        let calls = Mutex::new(0);
        let e = FakeEnclave::new(Box::new(move |_, _| {
            let mut c = calls.lock().unwrap();
            *c += 1;
            Err(if *c == 1 { rc::BAD_SIG } else { rc::BAD_BLOB })
        }));
        s.f.step(&e, &net, Instant::now()).await;
        assert_eq!(
            s.f.take_alarms(),
            vec![Alarm::BadRecord {
                seq: 1,
                code: rc::BAD_BLOB
            }]
        );
    }

    #[tokio::test]
    async fn stale_without_a_certificate_waits_and_alarms_only_after_the_bound() {
        let cfg = FollowerCfg {
            stale_alarm_after: Duration::from_secs(30),
            idle_probe: Duration::ZERO,
            ..FollowerCfg::default()
        };
        let mut s = setup(cfg);
        let a = s.peers[0];
        let net = FakeNet::new(dir(&s)).serve(FetchKind::Record, 1, a, file(1));
        let e = FakeEnclave::new(Box::new(|_, i| {
            if i.cert_bundle.is_empty() {
                Err(rc::STALE)
            } else {
                Ok(vec![])
            }
        }));
        let t0 = Instant::now();
        assert_eq!(
            s.f.step(&e, &net, t0).await,
            Step::Wait("stale: no quorum certificate yet")
        );
        assert_eq!(
            s.f.step(&e, &net, t0 + Duration::from_secs(29)).await,
            Step::Wait("stale: no quorum certificate yet")
        );
        assert!(s.f.take_alarms().is_empty());
        s.f.step(&e, &net, t0 + Duration::from_secs(30)).await;
        assert_eq!(s.f.take_alarms(), vec![Alarm::Stale { seq: 1, secs: 30 }]);
        // Transient: the node keeps following (and so keeps serving reads), however long it waits.
        assert_eq!(s.f.halted(), None);
    }

    /// A store holding records 1..=n, with a certificate on the seqs in `certified`.
    fn store_setup(n: u64, certified: &[u64]) -> Setup {
        let d = tempfile::tempdir().unwrap();
        let mut st = LogStore::open(d.path()).unwrap();
        for q in 1..=n {
            st.put(&rec(q)).unwrap();
        }
        for &q in certified {
            st.put_cert(
                q,
                &Cert {
                    view: VIEW,
                    bundle: vec![0xc0, q as u8],
                },
            )
            .unwrap();
        }
        let peers = vec![PeerId::random(), PeerId::random()];
        let f = Follower::new(FollowerCfg::default(), peers.clone(), st);
        Setup { _d: d, f, peers }
    }

    /// The certificate file a peer serves for `seq`.
    fn peer_cert_file(seq: u64, bundle: &[u8]) -> Vec<u8> {
        let d = tempfile::tempdir().unwrap();
        let mut st = LogStore::open(d.path()).unwrap();
        for q in 1..=seq {
            st.put(&rec(q)).unwrap();
        }
        st.put_cert(
            seq,
            &Cert {
                view: VIEW,
                bundle: bundle.to_vec(),
            },
        )
        .unwrap();
        std::fs::read(d.path().join(format!("{seq:020}.cert"))).unwrap()
    }

    #[tokio::test]
    async fn the_head_certificate_is_handed_to_the_enclave_and_again_after_a_period() {
        let e = FakeEnclave::ok();
        let t0 = Instant::now();
        // the head (3) has no certificate: nothing to hand over, whatever the lower ones have
        let mut s = store_setup(3, &[1, 2]);
        assert!(
            !s.f.note_head_cert(&e, t0).await,
            "an uncertified head is never noted"
        );
        assert!(e.notes.lock().unwrap().is_empty());
        // the head is certified: its certificate, not a lower one's
        let mut s2 = store_setup(3, &[1, 2, 3]);
        assert!(s2.f.note_head_cert(&e, t0).await);
        assert_eq!(
            *e.notes.lock().unwrap(),
            vec![vec![0xc0, 3]],
            "the head's own certificate"
        );
        // not again within the period; again after it (a restarted enclave forgot it)
        assert!(!s2.f.note_head_cert(&e, t0 + Duration::from_secs(1)).await);
        assert!(
            s2.f.note_head_cert(&e, t0 + Follower::NOTE_CERT_EVERY)
                .await
        );
        assert_eq!(e.notes.lock().unwrap().len(), 2);
        // a halted node hands nothing
        s.f.halted = Some(-1);
        assert!(!s.f.note_head_cert(&e, t0).await);
    }

    #[test]
    fn final_seq_is_the_contiguous_certified_prefix() {
        assert_eq!(store_setup(0, &[]).f.final_seq(), None, "nothing stored");
        assert_eq!(store_setup(3, &[]).f.final_seq(), None, "nothing certified");
        assert_eq!(
            store_setup(3, &[2, 3]).f.final_seq(),
            None,
            "the first stored batch is not certified"
        );
        assert_eq!(
            store_setup(3, &[1, 3]).f.final_seq(),
            Some(1),
            "a gap at 2 stops it at 1, though 3 is certified"
        );
        assert_eq!(store_setup(3, &[1, 2, 3]).f.final_seq(), Some(3));
    }

    #[tokio::test]
    async fn a_certificate_gap_is_filled_from_a_peer_after_the_sweep_period_and_never_before() {
        // the case the 10d-1c SIM run left on its restarted node: batches applied while catching up, their
        // shares long gone, so no certificate ever formed for them here
        let mut s = store_setup(4, &[1, 4]);
        let (a, b) = (s.peers[0], s.peers[1]);
        let net = FakeNet::new(dir(&s))
            .serve(FetchKind::Cert, 2, a, peer_cert_file(2, &[0xd2]))
            .serve(FetchKind::Cert, 3, b, peer_cert_file(3, &[0xd3]))
            .serve(FetchKind::Cert, 3, a, peer_cert_file(3, &[0xbb]));
        let e = FakeEnclave::ok();
        e.good.lock().unwrap().insert(vec![0xd2]);
        e.good.lock().unwrap().insert(vec![0xd3]);
        let t0 = Instant::now();
        assert_eq!(s.f.final_seq(), Some(1));
        assert_eq!(
            s.f.sweep_certs(&e, &net, t0).await,
            0,
            "the gap is only noted"
        );
        assert_eq!(
            s.f.sweep_certs(&e, &net, t0 + Duration::from_millis(4999))
                .await,
            0,
            "the shares may still be on their way: no fetch before the period"
        );
        assert!(
            net.fetches.lock().unwrap().is_empty(),
            "nothing asked of the peers yet"
        );
        assert_eq!(
            s.f.sweep_certs(&e, &net, t0 + Duration::from_secs(5)).await,
            2
        );
        assert_eq!(s.f.final_seq(), Some(4), "1..=4 are final now");
        assert_eq!(
            s.f.store().get_cert(3).unwrap().unwrap().bundle,
            vec![0xd3],
            "only the one the enclave verified"
        );
        assert_eq!(
            s.f.sweep_certs(&e, &net, t0 + Duration::from_secs(60))
                .await,
            0,
            "no gap, no fetch"
        );
    }

    #[tokio::test]
    async fn a_seq_no_peer_can_certify_stops_the_sweep_and_waits_a_full_period_again() {
        let mut s = store_setup(3, &[1]);
        let a = s.peers[0];
        // 3's certificate is out there, 2's is not: the sweep must not skip 2 (final is contiguous)
        let net = FakeNet::new(dir(&s)).serve(FetchKind::Cert, 3, a, peer_cert_file(3, &[0xd3]));
        let e = FakeEnclave::ok();
        e.good.lock().unwrap().insert(vec![0xd3]);
        let t0 = Instant::now();
        s.f.sweep_certs(&e, &net, t0).await;
        assert_eq!(
            s.f.sweep_certs(&e, &net, t0 + Duration::from_secs(5)).await,
            0
        );
        assert_eq!(s.f.final_seq(), Some(1));
        assert!(
            s.f.store().get_cert(3).unwrap().is_none(),
            "nothing past the seq that failed"
        );
        let asked = net.fetches.lock().unwrap().len();
        assert_eq!(
            s.f.sweep_certs(&e, &net, t0 + Duration::from_secs(9)).await,
            0
        );
        assert_eq!(
            net.fetches.lock().unwrap().len(),
            asked,
            "a failed seq waits a full period"
        );
        s.f.sweep_certs(&e, &net, t0 + Duration::from_secs(10))
            .await;
        assert!(
            net.fetches.lock().unwrap().len() > asked,
            "then it is asked again"
        );
    }

    #[tokio::test]
    async fn stale_catches_up_with_a_peer_certificate_the_enclave_verifies() {
        let mut s = setup(FollowerCfg::default());
        let (a, b) = (s.peers[0], s.peers[1]);
        let cert = vec![0xc1; 40];
        let bogus = vec![0xc2; 40];
        // The certificate's view: what the quorum signed, not this node's own (VIEW).
        const CV: [u8; 32] = [0xc7; 32];
        let cert_file = |c: &[u8]| {
            let d = tempfile::tempdir().unwrap();
            let mut st = LogStore::open(d.path()).unwrap();
            st.put(&rec(1)).unwrap();
            st.put_cert(
                1,
                &Cert {
                    view: CV,
                    bundle: c.to_vec(),
                },
            )
            .unwrap();
            std::fs::read(d.path().join(format!("{:020}.cert", 1))).unwrap()
        };
        let net = FakeNet::new(dir(&s))
            .serve(FetchKind::Record, 1, a, file(1))
            .serve(FetchKind::Cert, 1, a, cert_file(&bogus))
            .serve(FetchKind::Cert, 1, b, cert_file(&cert));
        let e = FakeEnclave::new(Box::new(|_, i| {
            if i.cert_bundle.is_empty() {
                Err(rc::STALE)
            } else {
                Ok(vec![])
            }
        }));
        e.good.lock().unwrap().insert(cert.clone());
        assert_eq!(
            s.f.step(&e, &net, Instant::now()).await,
            Step::Applied { seq: 1 }
        );
        assert!(
            !e.terms.lock().unwrap().is_empty()
                && e.terms.lock().unwrap().iter().all(|t| *t == TERM),
            "the certificate is checked under the batch header's term"
        );
        assert!(
            e.views.lock().unwrap().iter().all(|v| *v == CV),
            "a fetched certificate is checked over the view it carries"
        );
        assert_eq!(
            e.cert_views.lock().unwrap().last().copied().flatten(),
            Some(CV),
            "the catch-up apply gets the certificate's view beside its bundle"
        );
        // Applied with the certificate that verified, never with the one that did not.
        let applies = e.applies.lock().unwrap();
        assert_eq!(applies.last().unwrap().1, cert);
        assert!(applies.iter().all(|(_, c)| c != &bogus));
    }

    /// A certificate file for `seq` as a peer serves it.
    fn cert_file_for(seq: u64, view: [u8; 32], bundle: &[u8]) -> Vec<u8> {
        let d = tempfile::tempdir().unwrap();
        let mut st = LogStore::open(d.path()).unwrap();
        st.put(&rec(seq)).unwrap();
        st.put_cert(
            seq,
            &Cert {
                view,
                bundle: bundle.to_vec(),
            },
        )
        .unwrap();
        std::fs::read(d.path().join(format!("{seq:020}.cert"))).unwrap()
    }

    /// Only the empty-certificate apply is STALE; the rest applies when `copy_ok` accepts the copy.
    fn stale_rule(copy_ok: fn(&ApplyInput<'_>) -> bool) -> ApplyRule {
        Box::new(move |_, i| {
            if i.cert_bundle.is_empty() {
                Err(rc::STALE)
            } else if copy_ok(i) {
                Ok(vec![])
            } else {
                Err(rc::BAD_SIG)
            }
        })
    }

    #[tokio::test]
    async fn the_catch_up_certificate_is_stored_and_final_seq_advances_through_the_catch_up() {
        let mut s = setup(FollowerCfg::default());
        let a = s.peers[0];
        const CV: [u8; 32] = [0xc7; 32];
        let cert = vec![0xc1; 40];
        let mut net = FakeNet::new(dir(&s));
        for q in 1..=3 {
            net = net.serve(FetchKind::Record, q, a, file(q)).serve(
                FetchKind::Cert,
                q,
                a,
                cert_file_for(q, CV, &cert),
            );
        }
        let e = FakeEnclave::new(stale_rule(|_| true));
        e.good.lock().unwrap().insert(cert.clone());
        for q in 1..=3 {
            assert_eq!(
                s.f.step(&e, &net, Instant::now()).await,
                Step::Applied { seq: q }
            );
            assert_eq!(
                s.f.store().get_cert(q).unwrap(),
                Some(Cert {
                    view: CV,
                    bundle: cert.clone()
                }),
                "the certificate the catch-up apply accepted is stored with its record"
            );
            assert_eq!(s.f.final_seq(), Some(q));
        }
        // no further fetch was needed: each certificate came with its apply
        assert_eq!(
            net.fetches
                .lock()
                .unwrap()
                .iter()
                .filter(|f| f.0 == FetchKind::Cert)
                .count(),
            3
        );
    }

    #[tokio::test]
    async fn a_failed_apply_with_a_fetched_certificate_stores_no_certificate() {
        // Every copy fails even with the verified certificate: nothing is stored, and the certificate is
        // not kept for later either (the next step fetches it again).
        let mut s = setup(FollowerCfg {
            idle_probe: Duration::ZERO,
            ..FollowerCfg::default()
        });
        let a = s.peers[0];
        let cert = vec![0xc1; 40];
        let net = FakeNet::new(dir(&s))
            .serve(FetchKind::Record, 1, a, file(1))
            .serve(FetchKind::Cert, 1, a, cert_file_for(1, VIEW, &cert));
        let e = FakeEnclave::new(stale_rule(|_| false));
        e.good.lock().unwrap().insert(cert.clone());
        s.f.step(&e, &net, Instant::now()).await;
        assert_eq!(s.f.store().last_seq(), None);
        assert_eq!(s.f.store().get_cert(1).unwrap(), None::<Cert>);
        assert!(
            s.f.pending_certs.is_empty(),
            "a refused certificate is not kept"
        );

        // The certificate was handed to an apply that FAILED (peer a's copy), and the next copy (peer b's)
        // applied with it outright, never STALE-then-retried: that apply is not the one the certificate was
        // accepted in, so it is not stored. The record is; the sweep certifies it later.
        let mut s = setup(FollowerCfg::default());
        let (a, b) = (s.peers[0], s.peers[1]);
        let mut wrong = rec(1);
        wrong.sig_bundle = vec![1; 72];
        let net = FakeNet::new(dir(&s))
            .serve(FetchKind::Record, 1, a, encode_record(&wrong).unwrap())
            .serve(FetchKind::Record, 1, b, file(1))
            .serve(FetchKind::Cert, 1, a, cert_file_for(1, VIEW, &cert));
        let e = FakeEnclave::new(stale_rule(|i| i.sig_bundle == [7; 72]));
        e.good.lock().unwrap().insert(cert.clone());
        assert_eq!(
            s.f.step(&e, &net, Instant::now()).await,
            Step::Applied { seq: 1 }
        );
        assert_eq!(
            e.applies.lock().unwrap().len(),
            3,
            "a's copy STALE, a's copy with the certificate refused, b's copy applied"
        );
        assert_eq!(s.f.store().last_seq(), Some(1));
        assert_eq!(s.f.store().get_cert(1).unwrap(), None::<Cert>);
        assert_eq!(s.f.final_seq(), None);
    }

    #[tokio::test]
    async fn a_deferred_share_is_never_counted_until_the_enclave_checked_it() {
        let (mut s, e) = applied_one(true).await;
        let (a, b) = (s.peers[0], s.peers[1]);
        // Queued but not checked: nothing reaches the collector, and the enclave was not asked.
        let checks = *e.checks.lock().unwrap();
        let ua =
            s.f.on_inbound_deferred(LogInbound {
                author: a,
                msg: Parsed::Applied(share(1, 0xee)),
            })
            .unwrap();
        let ub =
            s.f.on_inbound_deferred(LogInbound {
                author: b,
                msg: Parsed::Applied(share(1, 0xb1)),
            })
            .unwrap();
        assert_eq!(*e.checks.lock().unwrap(), checks);
        assert_eq!(s.f.store().get_cert(1).unwrap(), None::<Cert>);
        // 0xee fails its check (an alarm, not counted); 0xb1 passes. The bundle 0xee+0xb1 would verify at
        // quorum here, so a counted unchecked share would make a certificate.
        e.good.lock().unwrap().insert(bundle(&[0xee, 0xb1], 1));
        e.good.lock().unwrap().insert(bundle(&[0xb1, 0xee], 1));
        let ca = check_share(&e, ua).await;
        s.f.on_share_checked(&e, ca).await;
        let cb = check_share(&e, ub).await;
        s.f.on_share_checked(&e, cb).await;
        assert_eq!(
            s.f.store().get_cert(1).unwrap(),
            None::<Cert>,
            "a share that failed its check was counted"
        );
        assert_eq!(
            s.f.take_alarms(),
            vec![Alarm::BadShare { seq: 1, author: a }]
        );
        // a checked share from a completes it
        let ua =
            s.f.on_inbound_deferred(LogInbound {
                author: a,
                msg: Parsed::Applied(share(1, 0xa1)),
            })
            .unwrap();
        let ca = check_share(&e, ua).await;
        s.f.on_share_checked(&e, ca).await;
        assert_eq!(
            s.f.store().get_cert(1).unwrap().map(|c| c.bundle),
            Some(bundle(&[0xb1, 0xa1], 1))
        );
    }

    #[tokio::test]
    async fn diverged_halts_and_nothing_more_is_applied() {
        let mut s = setup(FollowerCfg::default());
        let a = s.peers[0];
        let net = FakeNet::new(dir(&s))
            .serve(FetchKind::Record, 1, a, file(1))
            .serve(FetchKind::Record, 2, a, file(2));
        let e = FakeEnclave::new(Box::new(|_, _| Err(rc::DIVERGED)));
        assert_eq!(
            s.f.step(&e, &net, Instant::now()).await,
            Step::Halted(rc::DIVERGED)
        );
        assert_eq!(s.f.halted(), Some(rc::DIVERGED));
        assert_eq!(
            s.f.step(&e, &net, Instant::now()).await,
            Step::Halted(rc::DIVERGED)
        );
        assert_eq!(e.applies.lock().unwrap().len(), 1);
        assert_eq!(
            s.f.take_alarms(),
            vec![Alarm::Halted {
                seq: 1,
                code: rc::DIVERGED
            }]
        );
    }

    #[tokio::test]
    async fn a_fenced_head_halts_before_any_fetch() {
        let mut s = setup(FollowerCfg::default());
        let net = FakeNet::new(dir(&s)).serve(FetchKind::Record, 1, s.peers[0], file(1));
        let e = FakeEnclave::ok();
        e.head.lock().unwrap().fenced = true;
        assert_eq!(
            s.f.step(&e, &net, Instant::now()).await,
            Step::Halted(rc::FENCED)
        );
        assert!(net.fetches.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn not_in_log_mode_is_off_and_fetches_nothing() {
        let mut s = setup(FollowerCfg::default());
        let net = FakeNet::new(dir(&s)).serve(FetchKind::Record, 1, s.peers[0], file(1));
        let e = FakeEnclave::ok();
        e.head.lock().unwrap().on = false;
        assert_eq!(s.f.step(&e, &net, Instant::now()).await, Step::Off);
        assert!(net.fetches.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_transient_refusal_waits_without_an_alarm() {
        let mut s = setup(FollowerCfg::default());
        let net = FakeNet::new(dir(&s)).serve(FetchKind::Record, 1, s.peers[0], file(1));
        let e = FakeEnclave::new(Box::new(|_, _| Err(rc::NOT_YET)));
        assert_eq!(
            s.f.step(&e, &net, Instant::now()).await,
            Step::Wait("transient")
        );
        assert!(s.f.take_alarms().is_empty());
    }

    #[tokio::test]
    async fn the_store_behind_the_head_is_repaired_from_a_peer_first() {
        let mut s = setup(FollowerCfg::default());
        let a = s.peers[0];
        let net = FakeNet::new(dir(&s))
            .serve(FetchKind::Record, 1, a, file(1))
            .serve(FetchKind::Record, 2, a, file(2));
        let e = FakeEnclave::ok();
        // Crashed after the enclave applied 1 and before the store wrote it.
        *e.head.lock().unwrap() = Head {
            seq: 1,
            t_batch: 0,
            chain_hash: [1; 32],
            term: 0,
            fenced: false,
            on: true,
        };
        assert_eq!(
            s.f.step(&e, &net, Instant::now()).await,
            Step::Applied { seq: 2 }
        );
        assert_eq!(
            (s.f.store().first_seq(), s.f.store().last_seq()),
            (Some(1), Some(2))
        );
    }

    #[tokio::test]
    async fn a_repair_copy_with_another_chain_hash_is_not_stored() {
        let mut s = setup(FollowerCfg::default());
        let net = FakeNet::new(dir(&s)).serve(FetchKind::Record, 1, s.peers[0], file(1));
        let e = FakeEnclave::ok();
        *e.head.lock().unwrap() = Head {
            seq: 1,
            t_batch: 0,
            chain_hash: [9; 32],
            term: 0,
            fenced: false,
            on: true,
        };
        assert_eq!(
            s.f.step(&e, &net, Instant::now()).await,
            Step::Wait("the store is behind the enclave head")
        );
        assert_eq!(s.f.store().last_seq(), None);
        s.f.step(&e, &net, Instant::now()).await;
        assert_eq!(
            s.f.take_alarms(),
            vec![Alarm::StoreBehind {
                seq: 1,
                stored: None
            }]
        );
    }

    fn bundle(ks: &[u8], seq: u64) -> Vec<u8> {
        let e: Vec<_> = ks
            .iter()
            .map(|&k| (share(seq, k).pubkey.to_vec(), share(seq, k).der))
            .collect();
        crate::quorum_bundle::build(&e)
    }

    async fn applied_one(cert_verifies: bool) -> (Setup, FakeEnclave) {
        let mut s = setup(FollowerCfg::default());
        let net = FakeNet::new(dir(&s)).serve(FetchKind::Record, 1, s.peers[0], file(1));
        let e = FakeEnclave::new(Box::new(|_, _| Ok(vec![])));
        e.good
            .lock()
            .unwrap()
            .extend([bundle(&[0xa1], 1), bundle(&[0xb1], 1)]);
        if cert_verifies {
            e.good
                .lock()
                .unwrap()
                .extend([bundle(&[0xa1, 0xb1], 1), bundle(&[0xb1, 0xa1], 1)]);
        }
        assert_eq!(
            s.f.step(&e, &net, Instant::now()).await,
            Step::Applied { seq: 1 }
        );
        (s, e)
    }

    #[tokio::test]
    async fn a_share_the_enclave_rejects_is_an_alarm_and_is_not_counted() {
        let (mut s, e) = applied_one(true).await;
        let (a, b) = (s.peers[0], s.peers[1]);
        s.f.on_inbound(
            &e,
            LogInbound {
                author: a,
                msg: Parsed::Applied(share(1, 0xee)),
            },
        )
        .await;
        assert_eq!(
            s.f.take_alarms(),
            vec![Alarm::BadShare { seq: 1, author: a }]
        );
        s.f.on_inbound(
            &e,
            LogInbound {
                author: b,
                msg: Parsed::Applied(share(1, 0xb1)),
            },
        )
        .await;
        // Had the rejected share counted, these two would have made a certificate.
        assert_eq!(s.f.store().get_cert(1).unwrap(), None::<Cert>);
        s.f.on_inbound(
            &e,
            LogInbound {
                author: a,
                msg: Parsed::Applied(share(1, 0xa1)),
            },
        )
        .await;
        assert_eq!(
            s.f.store().get_cert(1).unwrap().map(|c| c.bundle),
            Some(bundle(&[0xb1, 0xa1], 1))
        );
    }

    #[tokio::test]
    async fn a_certificate_is_stored_only_once_it_verifies_at_quorum() {
        let (mut s, e) = applied_one(true).await;
        let (a, b) = (s.peers[0], s.peers[1]);
        s.f.on_inbound(
            &e,
            LogInbound {
                author: a,
                msg: Parsed::Applied(share(1, 0xa1)),
            },
        )
        .await;
        s.f.on_inbound(
            &e,
            LogInbound {
                author: b,
                msg: Parsed::Applied(share(1, 0xb1)),
            },
        )
        .await;
        assert_eq!(
            s.f.store().get_cert(1).unwrap().map(|c| c.bundle),
            Some(bundle(&[0xa1, 0xb1], 1))
        );
        assert!(
            e.terms.lock().unwrap().iter().all(|t| *t == TERM),
            "each peer share and the assembled certificate are checked under the share's term"
        );
        assert!(
            e.views.lock().unwrap().iter().all(|v| *v == VIEW),
            "… and over the view the shares carry"
        );
        assert_eq!(
            s.f.store().get_cert(1).unwrap().map(|c| c.view),
            Some(VIEW),
            "the stored certificate keeps the view it certifies"
        );

        let (mut s, e) = applied_one(false).await;
        let (a, b) = (s.peers[0], s.peers[1]);
        s.f.on_inbound(
            &e,
            LogInbound {
                author: a,
                msg: Parsed::Applied(share(1, 0xa1)),
            },
        )
        .await;
        s.f.on_inbound(
            &e,
            LogInbound {
                author: b,
                msg: Parsed::Applied(share(1, 0xb1)),
            },
        )
        .await;
        assert_eq!(s.f.store().get_cert(1).unwrap(), None::<Cert>);
    }

    #[tokio::test]
    async fn shares_and_announcements_far_from_this_nodes_own_seq_are_ignored_unchecked() {
        let cfg = FollowerCfg {
            window: 8,
            ..FollowerCfg::default()
        };
        let mut s = setup(cfg);
        let a = s.peers[0];
        let e = FakeEnclave::ok();
        s.f.on_inbound(
            &e,
            LogInbound {
                author: a,
                msg: Parsed::Applied(share(9, 0xa1)),
            },
        )
        .await;
        assert_eq!(
            *e.checks.lock().unwrap(),
            0,
            "a share outside the window reached the enclave"
        );
        s.f.on_inbound(
            &e,
            LogInbound {
                author: a,
                msg: Parsed::Applied(share(8, 0xa1)),
            },
        )
        .await;
        assert_eq!(
            *e.checks.lock().unwrap(),
            1,
            "a share inside the window was not checked"
        );
        s.f.on_inbound(
            &e,
            LogInbound {
                author: a,
                msg: announce(9),
            },
        )
        .await;
        assert!(s.f.announced.is_empty());
        s.f.on_inbound(
            &e,
            LogInbound {
                author: a,
                msg: announce(8),
            },
        )
        .await;
        assert_eq!(s.f.announced.len(), 1);
        // The window stays anchored to this node's own stored seq, not to what peers announced: a share
        // just past it is still dropped unchecked after a far announcement was accepted.
        s.f.on_inbound(
            &e,
            LogInbound {
                author: a,
                msg: Parsed::Applied(share(9, 0xa1)),
            },
        )
        .await;
        assert_eq!(
            *e.checks.lock().unwrap(),
            1,
            "the window followed a peer's announcement"
        );
    }

    #[tokio::test]
    async fn prune_forgets_what_fell_behind_the_window_but_keeps_a_halt() {
        let cfg = FollowerCfg {
            window: 2,
            ..FollowerCfg::default()
        };
        let mut s = setup(cfg);
        for q in 1..=5 {
            s.f.store.put(&rec(q)).unwrap();
        }
        let p = s.peers[0];
        for q in [3, 4] {
            if let Parsed::Announce(a) = announce(q) {
                s.f.announced.insert(q, (a, p));
            }
            s.f.pending_certs.insert(
                q,
                Cert {
                    view: VIEW,
                    bundle: vec![q as u8],
                },
            );
            s.f.raise(Alarm::NonMemberSig { seq: q });
        }
        s.f.raise(Alarm::Halted {
            seq: 1,
            code: rc::DIVERGED,
        });
        s.f.prune();
        // Own seq 5, window 2: seq 3 is behind (≤ 5 − 2), seq 4 is kept.
        assert_eq!(s.f.announced.keys().copied().collect::<Vec<_>>(), vec![4]);
        assert_eq!(
            s.f.pending_certs.keys().copied().collect::<Vec<_>>(),
            vec![4]
        );
        assert!(!s.f.raised.contains(&Alarm::NonMemberSig { seq: 3 }));
        assert!(s.f.raised.contains(&Alarm::NonMemberSig { seq: 4 }));
        assert!(s.f.raised.contains(&Alarm::Halted {
            seq: 1,
            code: rc::DIVERGED
        }));
    }

    #[tokio::test]
    async fn a_store_more_than_one_behind_cannot_be_repaired_and_alarms() {
        let mut s = setup(FollowerCfg::default());
        let a = s.peers[0];
        s.f.store.put(&rec(1)).unwrap();
        // Every peer has every record, yet a store at 1 cannot take 3 (it is append-only and contiguous).
        let net = FakeNet::new(dir(&s))
            .serve(FetchKind::Record, 2, a, file(2))
            .serve(FetchKind::Record, 3, a, file(3))
            .serve(FetchKind::Record, 4, a, file(4));
        let e = FakeEnclave::ok();
        *e.head.lock().unwrap() = Head {
            seq: 3,
            t_batch: 0,
            chain_hash: [3; 32],
            term: 0,
            fenced: false,
            on: true,
        };
        assert_eq!(
            s.f.step(&e, &net, Instant::now()).await,
            Step::Wait("the store is behind the enclave head")
        );
        assert!(e.applies.lock().unwrap().is_empty());
        assert_eq!(
            s.f.take_alarms(),
            vec![Alarm::StoreBehind {
                seq: 3,
                stored: Some(1)
            }]
        );
    }

    /// 10d-1d O-b: a node that stored batch 3 (uncertified) while the cluster certified a different
    /// batch 3 and built 4 on it. The enclave refuses 4 (DIVERGED: it chains on the other 3).
    fn orphan_case(
        own_certified: bool,
        cluster_differs: bool,
        cluster_cert_verifies: bool,
    ) -> (Setup, FakeEnclave, FakeNet) {
        let s = store_setup(3, if own_certified { &[1, 2, 3] } else { &[1, 2] });
        let a = s.peers[0];
        let mut theirs = rec(3);
        if cluster_differs {
            theirs.chain_hash = [0x33; 32];
            theirs.batch[100..108].copy_from_slice(&(TERM + 1).to_be_bytes());
        }
        let bundle = vec![0xc1, 3];
        let net = FakeNet::new(dir(&s))
            .serve(FetchKind::Record, 3, a, encode_record(&theirs).unwrap())
            .serve(FetchKind::Cert, 3, a, peer_cert_file(3, &bundle))
            .serve(FetchKind::Record, 4, a, file(4));
        let e = FakeEnclave::new(Box::new(|_, _| Err(rc::DIVERGED)));
        {
            let mut h = e.head.lock().unwrap();
            h.seq = 3;
            h.chain_hash = [3; 32];
        }
        if cluster_cert_verifies {
            e.good.lock().unwrap().insert(bundle);
        }
        (s, e, net)
    }

    #[tokio::test]
    async fn an_uncertified_batch_the_cluster_replaced_is_reported_orphaned() {
        let (mut s, e, net) = orphan_case(false, true, true);
        assert_eq!(
            s.f.step(&e, &net, Instant::now()).await,
            Step::Halted(rc::DIVERGED)
        );
        assert_eq!(s.f.orphaned(), Some((3, TERM)), "own seq and own term");
        let alarms = s.f.take_alarms();
        assert!(
            alarms.contains(&Alarm::Orphaned { seq: 3, term: TERM }),
            "{alarms:?}"
        );
        assert!(alarms.contains(&Alarm::Halted {
            seq: 4,
            code: rc::DIVERGED
        }));
        // the cluster's certificate was checked under ITS batch's term and chain hash
        assert_eq!(e.terms.lock().unwrap().last().copied(), Some(TERM + 1));
    }

    #[tokio::test]
    async fn a_view_minority_at_an_uncertified_own_last_seq_is_checked_for_an_orphan_first() {
        // the view compare names this node odd at 3, its own uncertified last batch, which the cluster replaced
        let (mut s, e, net) = orphan_case(false, true, true);
        s.f.halt_view_minority(3);
        assert_eq!(s.f.halted(), None, "not halted on the view alone");
        assert_eq!(
            s.f.step(&e, &net, Instant::now()).await,
            Step::Halted(rc::DIVERGED)
        );
        assert_eq!(s.f.orphaned(), Some((3, TERM)));
        let alarms = s.f.take_alarms();
        assert!(
            alarms.contains(&Alarm::Orphaned { seq: 3, term: TERM }),
            "{alarms:?}"
        );
        assert!(
            !alarms
                .iter()
                .any(|a| matches!(a, Alarm::ViewMinority { .. })),
            "{alarms:?}"
        );
    }

    #[tokio::test]
    async fn a_view_minority_without_an_orphan_proof_at_an_unsigned_own_head_does_not_halt() {
        // no quorum certifies the cluster's batch: no orphan proof
        let (mut s, e, net) = orphan_case(false, true, false);
        s.f.halt_view_minority(3);
        let t0 = Instant::now();
        assert!(
            matches!(s.f.step(&e, &net, t0).await, Step::Wait(_)),
            "waits within cert_sweep"
        );
        assert_eq!(s.f.halted(), None);
        let later = t0 + s.f.cfg.cert_sweep + Duration::from_secs(1);
        // gen15 G6 (O1): this node never signed its odd head (no own share held): no sticky halt; the NACK /
        // ABANDON path or a later certificate resolves it
        assert!(
            matches!(s.f.step(&e, &net, later).await, Step::Wait(_)),
            "O1: an unsigned odd head is not halted"
        );
        assert_eq!(s.f.halted(), None);
        assert!(!s.f.take_alarms().contains(&Alarm::ViewMinority { seq: 3 }));
    }

    #[tokio::test]
    async fn a_view_minority_at_a_signed_own_head_still_halts_after_cert_sweep() {
        // gen15 G6 (O1) keeps the halt for a head this node SIGNED: its share is out, the enclave never
        // retires that head (-261), so a view minority there is a real divergence
        let (mut s, e, net) = orphan_case(false, true, false);
        s.f.own_shares
            .insert(3, (Outgoing::share_request(3, 0), None));
        s.f.halt_view_minority(3);
        let t0 = Instant::now();
        assert!(
            matches!(s.f.step(&e, &net, t0).await, Step::Wait(_)),
            "waits within cert_sweep"
        );
        assert_eq!(s.f.halted(), None);
        let later = t0 + s.f.cfg.cert_sweep + Duration::from_secs(1);
        assert_eq!(
            s.f.step(&e, &net, later).await,
            Step::Halted(rc::DIVERGED),
            "O1: a signed odd head still halts"
        );
        assert!(s.f.take_alarms().contains(&Alarm::ViewMinority { seq: 3 }));
    }

    #[tokio::test]
    async fn a_view_minority_at_a_certified_or_earlier_seq_halts_at_once() {
        // own 3 certified: never an orphan
        let (mut s, _e, _net) = orphan_case(true, true, true);
        s.f.halt_view_minority(3);
        assert_eq!(s.f.halted(), Some(rc::DIVERGED));
        // not the last stored seq
        let (mut s, _e, _net) = orphan_case(false, true, true);
        s.f.halt_view_minority(2);
        assert_eq!(s.f.halted(), Some(rc::DIVERGED));
    }

    #[tokio::test]
    async fn no_orphan_without_a_cluster_certificate_or_a_different_batch_or_when_own_is_certified()
    {
        for (own_cert, differs, verifies, why) in [
            (
                false,
                true,
                false,
                "a different batch no quorum certified proves nothing",
            ),
            (
                false,
                false,
                true,
                "the cluster holds this node's own batch",
            ),
            (true, true, true, "a certified batch cannot be orphaned"),
        ] {
            let (mut s, e, net) = orphan_case(own_cert, differs, verifies);
            assert_eq!(
                s.f.step(&e, &net, Instant::now()).await,
                Step::Halted(rc::DIVERGED),
                "{why}"
            );
            assert_eq!(s.f.orphaned(), None, "{why}");
            assert!(
                !s.f.take_alarms()
                    .iter()
                    .any(|a| matches!(a, Alarm::Orphaned { .. })),
                "{why}"
            );
        }
    }

    fn share_requests(net: &FakeNet) -> Vec<u64> {
        net.published
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(g, _)| match g {
                LogGossip::ShareRequest { seq, .. } => Some(*seq),
                _ => None,
            })
            .collect()
    }

    /// 10d-1d F4: no member serves a certificate for 2 (every share for it was dropped): this node asks
    /// for the shares again, and the re-sent ones make it final.
    #[tokio::test]
    async fn a_seq_no_member_has_a_certificate_for_is_asked_for_and_the_re_sent_shares_certify_it()
    {
        let mut s = store_setup(2, &[1]);
        let (a, b) = (s.peers[0], s.peers[1]);
        let net = FakeNet::new(dir(&s));
        let e = FakeEnclave::ok();
        e.good.lock().unwrap().extend([
            bundle(&[0xa1], 2),
            bundle(&[0xb1], 2),
            bundle(&[0xa1, 0xb1], 2),
            bundle(&[0xb1, 0xa1], 2),
        ]);
        let t0 = Instant::now();
        s.f.sweep_certs(&e, &net, t0).await;
        s.f.sweep_certs(&e, &net, t0 + Duration::from_secs(4)).await;
        assert!(
            share_requests(&net).is_empty(),
            "not before the sweep period"
        );
        s.f.sweep_certs(&e, &net, t0 + Duration::from_secs(5)).await;
        assert_eq!(share_requests(&net), vec![2], "asked once, for the gap");
        for (author, k) in [(a, 0xa1), (b, 0xb1)] {
            s.f.on_inbound(
                &e,
                LogInbound {
                    author,
                    msg: Parsed::Applied(share(2, k)),
                },
            )
            .await;
        }
        assert_eq!(s.f.final_seq(), Some(2));
    }

    /// 10d-1d F4, the other side: this node re-sends the share it signed, at most once per sweep period,
    /// and has nothing to send for a seq it did not sign.
    #[tokio::test]
    async fn an_own_share_is_re_sent_on_request_at_most_once_per_period() {
        let mut s = setup(FollowerCfg::default());
        let net = FakeNet::new(dir(&s)).serve(FetchKind::Record, 1, s.peers[0], file(1));
        let e = FakeEnclave::ok();
        let t0 = Instant::now();
        assert_eq!(s.f.step(&e, &net, t0).await, Step::Applied { seq: 1 });
        let signed = net
            .published
            .lock()
            .unwrap()
            .iter()
            .find(|(g, _)| matches!(g, LogGossip::Applied { seq: 1, .. }))
            .expect("the share was published")
            .0
            .clone();
        let again = s.f.share_to_resend(1, t0).expect("re-sent");
        assert_eq!(again.gossip(), &signed, "the same share, byte for byte");
        assert!(
            s.f.share_to_resend(1, t0 + Duration::from_secs(4))
                .is_none(),
            "not twice within a period"
        );
        assert!(s
            .f
            .share_to_resend(1, t0 + Duration::from_secs(5))
            .is_some());
        assert!(
            s.f.share_to_resend(2, t0).is_none(),
            "nothing it did not sign"
        );
    }

    /// 10d-1d R3: the highest seq a member announced, within the window; this node's own store counts.
    #[tokio::test]
    async fn max_seen_seq_is_the_highest_announcement_in_the_window() {
        let cfg = FollowerCfg {
            window: 8,
            ..FollowerCfg::default()
        };
        let mut s = setup(cfg);
        let a = s.peers[0];
        let e = FakeEnclave::ok();
        assert_eq!(s.f.max_seen_seq(), None);
        for q in [3, 9, 2] {
            s.f.on_inbound(
                &e,
                LogInbound {
                    author: a,
                    msg: announce(q),
                },
            )
            .await;
        }
        assert_eq!(
            s.f.max_seen_seq(),
            Some(3),
            "9 is outside the window, 2 is lower"
        );
    }

    /// The node loop is one task: a step must not ask the peers for an unannounced seq every round.
    #[tokio::test]
    async fn an_unannounced_next_seq_is_probed_at_most_every_idle_probe_and_never_by_the_leader() {
        let mut s = setup(FollowerCfg::default());
        let a = s.peers[0];
        let net = FakeNet::new(dir(&s));
        let e = FakeEnclave::new(Box::new(|_, _| Ok(vec![])));
        let t0 = Instant::now();
        assert_eq!(s.f.step(&e, &net, t0).await, Step::Idle);
        let first = net.fetches_to(a);
        assert_eq!(first, 1, "the first step probes");
        assert_eq!(
            s.f.step(&e, &net, t0 + Duration::from_secs(1)).await,
            Step::Idle
        );
        assert_eq!(net.fetches_to(a), first, "within idle_probe: no fetch");
        assert_eq!(
            s.f.step(&e, &net, t0 + Duration::from_secs(5)).await,
            Step::Idle
        );
        assert_eq!(
            net.fetches_to(a),
            first + 1,
            "after idle_probe: probed again"
        );
        s.f.set_leading(true);
        assert_eq!(
            s.f.step(&e, &net, t0 + Duration::from_secs(60)).await,
            Step::Idle
        );
        assert_eq!(
            net.fetches_to(a),
            first + 1,
            "the producing leader never probes"
        );
        // an announcement of the next seq is fetched at once, leader or not
        s.f.on_inbound(
            &e,
            LogInbound {
                author: a,
                msg: announce(1),
            },
        )
        .await;
        s.f.step(&e, &net, t0 + Duration::from_secs(61)).await;
        assert_eq!(net.fetches_to(a), first + 2, "announced: fetched");
    }

    #[tokio::test]
    async fn a_peer_that_timed_out_is_skipped_until_its_backoff_ends() {
        let mut s = setup(FollowerCfg {
            idle_probe: Duration::ZERO,
            peer_backoff: Duration::from_millis(300),
            ..FollowerCfg::default()
        });
        let (a, b) = (s.peers[0], s.peers[1]);
        let net = FakeNet::new(dir(&s)).down(a);
        let e = FakeEnclave::new(Box::new(|_, _| Ok(vec![])));
        let now = Instant::now();
        s.f.step(&e, &net, now).await;
        assert_eq!((net.fetches_to(a), net.fetches_to(b)), (1, 1));
        assert_eq!(s.f.unreachable_peers(), vec![a]);
        s.f.step(&e, &net, now).await;
        s.f.step(&e, &net, now).await;
        assert_eq!(net.fetches_to(a), 1, "in backoff: not asked");
        assert_eq!(net.fetches_to(b), 3, "the reachable peer still is");
        tokio::time::sleep(Duration::from_millis(350)).await;
        s.f.step(&e, &net, now).await;
        assert_eq!(net.fetches_to(a), 2, "backoff over: asked again");
        // the second failure doubles the backoff
        let (_, d) = s.f.unreachable[&a];
        assert_eq!(d, Duration::from_millis(600));
    }

    #[tokio::test]
    async fn a_peer_heard_from_leaves_backoff_at_once() {
        let mut s = setup(FollowerCfg {
            idle_probe: Duration::ZERO,
            peer_backoff: Duration::from_secs(60),
            ..FollowerCfg::default()
        });
        let a = s.peers[0];
        let net = FakeNet::new(dir(&s)).down(a);
        let e = FakeEnclave::new(Box::new(|_, _| Ok(vec![])));
        let now = Instant::now();
        s.f.step(&e, &net, now).await;
        assert_eq!(s.f.unreachable_peers(), vec![a]);
        s.f.heard_from(a);
        assert!(s.f.unreachable_peers().is_empty());
        s.f.step(&e, &net, now).await;
        assert_eq!(
            net.fetches_to(a),
            2,
            "asked again without waiting out the backoff"
        );
    }
}
