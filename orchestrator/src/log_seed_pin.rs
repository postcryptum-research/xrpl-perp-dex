//! Seeding the log head's mark pin.
//!
//! The enclave bounds how far the mark may move per second of ledger time, measured from the pin of
//! the head batch. A head loaded from state saved before that bound existed carries no pin: the
//! enclave then neither builds nor applies a batch (`PIN_UNSEEDED`) until the host hands it the head
//! batch's bytes. The enclave hashes those bytes itself and accepts them only if they are the batch
//! its head names, so nothing here can choose the pin.
//!
//! This loop checks the head now and then (an enclave restarted before its next save loads the
//! unseeded state again) and seeds it from this node's log store, or else from a member's copy.
//! It never forces anything: if no copy of the head batch is found, the node stays unable to lead or
//! apply, and the warning says so.

use std::time::Duration;

use async_trait::async_trait;
use libp2p::PeerId;
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use crate::log_client::{Head, LogClient, LogError, LogOutcome};

/// The enclave side of seeding.
#[async_trait]
pub trait SeedEnclave: Send + Sync {
    async fn head(&self) -> Result<Head, LogError>;
    /// `None`: the enclave does not report a pin (a build without the mark bound).
    async fn pin_set(&self) -> Result<Option<bool>, LogError>;
    /// `Ok(false)`: the enclave has no seed route.
    async fn seed_pin(&self, batch: &[u8]) -> Result<bool, LogError>;
}

#[async_trait]
impl SeedEnclave for LogClient {
    async fn head(&self) -> Result<Head, LogError> {
        LogClient::head(self).await
    }
    async fn pin_set(&self) -> Result<Option<bool>, LogError> {
        LogClient::pin_set(self).await
    }
    async fn seed_pin(&self, batch: &[u8]) -> Result<bool, LogError> {
        LogClient::seed_pin(self, batch).await
    }
}

/// Where a copy of a batch may come from.
#[async_trait]
pub trait BatchSource: Send + Sync {
    /// The batch at `seq` from this node's own log store.
    async fn local(&self, seq: u64) -> Option<Vec<u8>>;
    /// The batch at `seq` from a member's store.
    async fn peer_copy(&self, seq: u64, peer: PeerId) -> Option<Vec<u8>>;
}

/// What one check came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeedOutcome {
    /// No log, a genesis head, a fenced head, or the pin is already set.
    NotNeeded,
    /// The enclave predates the mark bound.
    Unsupported,
    /// The pin was seeded from the head batch.
    Seeded { seq: u64, from_peer: bool },
    /// No copy of the head batch was found: this node cannot lead or apply until one is.
    NoBatch { seq: u64 },
    /// The enclave refused the seed.
    Refused { seq: u64, code: i64 },
    /// The enclave could not be read; try again later.
    Unreadable(String),
}

/// Whether `batch` is the batch a head with `chain_hash` names.
pub fn is_head_batch(batch: &[u8], chain_hash: &[u8; 32]) -> bool {
    Sha256::digest(batch).as_slice() == chain_hash
}

/// One check: seed the pin if the head needs it.
pub async fn seed_once(
    enclave: &dyn SeedEnclave,
    batches: &dyn BatchSource,
    peers: &[PeerId],
) -> SeedOutcome {
    let head = match enclave.head().await {
        Ok(h) => h,
        Err(e) => return SeedOutcome::Unreadable(e.to_string()),
    };
    if !head.on || head.seq == 0 || head.fenced {
        return SeedOutcome::NotNeeded;
    }
    match enclave.pin_set().await {
        Ok(None) => return SeedOutcome::Unsupported,
        Ok(Some(true)) => return SeedOutcome::NotNeeded,
        Ok(Some(false)) => {}
        Err(e) => return SeedOutcome::Unreadable(e.to_string()),
    }
    let mut found = None;
    if let Some(b) = batches.local(head.seq).await {
        if is_head_batch(&b, &head.chain_hash) {
            found = Some((b, false));
        }
    }
    if found.is_none() {
        for p in peers {
            if let Some(b) = batches.peer_copy(head.seq, *p).await {
                if is_head_batch(&b, &head.chain_hash) {
                    found = Some((b, true));
                    break;
                }
            }
        }
    }
    let Some((batch, from_peer)) = found else {
        return SeedOutcome::NoBatch { seq: head.seq };
    };
    match enclave.seed_pin(&batch).await {
        Ok(true) => SeedOutcome::Seeded {
            seq: head.seq,
            from_peer,
        },
        Ok(false) => SeedOutcome::Unsupported,
        Err(LogError::Enclave(LogOutcome::Refused(code)))
        | Err(LogError::Enclave(LogOutcome::Transient(code)))
        | Err(LogError::Enclave(LogOutcome::Halted(code))) => SeedOutcome::Refused {
            seq: head.seq,
            code,
        },
        Err(e) => SeedOutcome::Unreadable(e.to_string()),
    }
}

/// Check every `every`, for as long as the process runs. Logs only when the outcome changes.
pub async fn run(
    enclave: &dyn SeedEnclave,
    batches: &dyn BatchSource,
    peers: Vec<PeerId>,
    every: Duration,
) {
    let mut last: Option<SeedOutcome> = None;
    loop {
        let o = seed_once(enclave, batches, &peers).await;
        if last.as_ref() != Some(&o) {
            match &o {
                SeedOutcome::NotNeeded => {}
                SeedOutcome::Unsupported => {
                    info!("log mark pin: the enclave has no mark bound; nothing to seed")
                }
                SeedOutcome::Seeded { seq, from_peer } => {
                    info!(seq, from_peer, "log mark pin seeded from the head batch")
                }
                SeedOutcome::NoBatch { seq } => warn!(
                    seq,
                    "log mark pin: the head batch is in neither this node's log store nor a member's; \
                     this node cannot lead or apply until its head is seeded"
                ),
                SeedOutcome::Refused { seq, code } => warn!(
                    seq,
                    code, "log mark pin: the enclave refused the seed; this node cannot lead or apply"
                ),
                SeedOutcome::Unreadable(why) => warn!(reason = why.as_str(), "log mark pin: enclave unreadable"),
            }
        }
        last = Some(o);
        tokio::time::sleep(every).await;
    }
}

/// The batch bytes out of an encoded log-store record.
pub fn batch_of_record(bytes: &[u8], seq: u64) -> Option<Vec<u8>> {
    let r = crate::log_store::decode_record(bytes).ok()?;
    (r.seq == seq).then_some(r.batch)
}

/// This node's store (read-only, by file) and the members over the log transport.
pub struct StoreAndPeers {
    pub store_dir: std::path::PathBuf,
    pub net: crate::log_node::NetAdapter,
}

#[async_trait]
impl BatchSource for StoreAndPeers {
    async fn local(&self, seq: u64) -> Option<Vec<u8>> {
        let bytes = crate::log_store::LogStore::read_record_file(&self.store_dir, seq).ok()??;
        batch_of_record(&bytes, seq)
    }
    async fn peer_copy(&self, seq: u64, peer: PeerId) -> Option<Vec<u8>> {
        use crate::log_follower::Net;
        let bytes = self
            .net
            .fetch(crate::log_wire::FetchKind::Record, seq, peer)
            .await
            .ok()??;
        batch_of_record(&bytes, seq)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    struct FakeEnclave {
        head: Head,
        pin_set: Mutex<Option<bool>>,
        route: bool,
        refuse: Option<i64>,
        seeded_with: Mutex<Vec<Vec<u8>>>,
    }

    impl FakeEnclave {
        fn new(seq: u64, chain_hash: [u8; 32], pin_set: Option<bool>) -> Self {
            Self {
                head: Head {
                    seq,
                    t_batch: 100,
                    chain_hash,
                    term: 1,
                    fenced: false,
                    on: true,
                },
                pin_set: Mutex::new(pin_set),
                route: true,
                refuse: None,
                seeded_with: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl SeedEnclave for FakeEnclave {
        async fn head(&self) -> Result<Head, LogError> {
            Ok(self.head.clone())
        }
        async fn pin_set(&self) -> Result<Option<bool>, LogError> {
            Ok(*self.pin_set.lock().unwrap())
        }
        async fn seed_pin(&self, batch: &[u8]) -> Result<bool, LogError> {
            if !self.route {
                return Ok(false);
            }
            if let Some(c) = self.refuse {
                return Err(LogError::Enclave(LogOutcome::from_rc(c)));
            }
            // the enclave's own check
            if !is_head_batch(batch, &self.head.chain_hash) {
                return Err(LogError::Enclave(LogOutcome::from_rc(
                    crate::log_client::rc::PIN_SEED_BAD,
                )));
            }
            self.seeded_with.lock().unwrap().push(batch.to_vec());
            *self.pin_set.lock().unwrap() = Some(true);
            Ok(true)
        }
    }

    #[derive(Default)]
    struct FakeBatches {
        local: HashMap<u64, Vec<u8>>,
        peers: HashMap<PeerId, HashMap<u64, Vec<u8>>>,
    }

    #[async_trait]
    impl BatchSource for FakeBatches {
        async fn local(&self, seq: u64) -> Option<Vec<u8>> {
            self.local.get(&seq).cloned()
        }
        async fn peer_copy(&self, seq: u64, peer: PeerId) -> Option<Vec<u8>> {
            self.peers.get(&peer).and_then(|m| m.get(&seq)).cloned()
        }
    }

    fn hash(b: &[u8]) -> [u8; 32] {
        Sha256::digest(b).into()
    }

    #[tokio::test]
    async fn an_unseeded_head_is_seeded_from_the_local_store() {
        let batch = b"head batch at seq 7".to_vec();
        let enc = FakeEnclave::new(7, hash(&batch), Some(false));
        let mut src = FakeBatches::default();
        src.local.insert(7, batch.clone());
        assert_eq!(
            seed_once(&enc, &src, &[]).await,
            SeedOutcome::Seeded {
                seq: 7,
                from_peer: false
            }
        );
        assert_eq!(*enc.seeded_with.lock().unwrap(), vec![batch]);
        // the next check sees the pin and does nothing
        assert_eq!(seed_once(&enc, &src, &[]).await, SeedOutcome::NotNeeded);
        assert_eq!(enc.seeded_with.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_missing_or_wrong_local_copy_falls_back_to_a_member() {
        let batch = b"the real head batch".to_vec();
        let enc = FakeEnclave::new(9, hash(&batch), Some(false));
        let (p1, p2) = (PeerId::random(), PeerId::random());
        let mut src = FakeBatches::default();
        src.local.insert(9, b"another batch at seq 9".to_vec());
        src.peers
            .insert(p1, HashMap::from([(9, b"forged".to_vec())]));
        src.peers.insert(p2, HashMap::from([(9, batch.clone())]));
        assert_eq!(
            seed_once(&enc, &src, &[p1, p2]).await,
            SeedOutcome::Seeded {
                seq: 9,
                from_peer: true
            }
        );
        // only the batch that hashes to the head was ever handed to the enclave
        assert_eq!(*enc.seeded_with.lock().unwrap(), vec![batch]);
    }

    #[tokio::test]
    async fn no_copy_of_the_head_batch_leaves_the_node_unseeded() {
        let enc = FakeEnclave::new(4, [7u8; 32], Some(false));
        let src = FakeBatches::default();
        assert_eq!(
            seed_once(&enc, &src, &[PeerId::random()]).await,
            SeedOutcome::NoBatch { seq: 4 }
        );
        assert!(enc.seeded_with.lock().unwrap().is_empty());
        assert_eq!(*enc.pin_set.lock().unwrap(), Some(false));
    }

    #[tokio::test]
    async fn an_enclave_without_the_mark_bound_is_left_alone() {
        // no log_pin_set in the price status
        let enc = FakeEnclave::new(5, [1u8; 32], None);
        let mut src = FakeBatches::default();
        src.local.insert(5, b"x".to_vec());
        assert_eq!(seed_once(&enc, &src, &[]).await, SeedOutcome::Unsupported);
        // a status that says unseeded but no route (404 / "Not found")
        let batch = b"y".to_vec();
        let mut enc = FakeEnclave::new(5, hash(&batch), Some(false));
        enc.route = false;
        src.local.insert(5, batch);
        assert_eq!(seed_once(&enc, &src, &[]).await, SeedOutcome::Unsupported);
    }

    #[tokio::test]
    async fn genesis_fenced_and_seeded_heads_need_nothing() {
        let src = FakeBatches::default();
        let enc = FakeEnclave::new(0, [0u8; 32], Some(false));
        assert_eq!(seed_once(&enc, &src, &[]).await, SeedOutcome::NotNeeded);
        let mut enc = FakeEnclave::new(3, [0u8; 32], Some(false));
        enc.head.fenced = true;
        assert_eq!(seed_once(&enc, &src, &[]).await, SeedOutcome::NotNeeded);
        let enc = FakeEnclave::new(3, [0u8; 32], Some(true));
        assert_eq!(seed_once(&enc, &src, &[]).await, SeedOutcome::NotNeeded);
    }

    #[tokio::test]
    async fn a_refused_seed_is_reported_with_its_code() {
        let batch = b"b".to_vec();
        let mut enc = FakeEnclave::new(2, hash(&batch), Some(false));
        enc.refuse = Some(crate::log_client::rc::PIN_SEED_BAD);
        let mut src = FakeBatches::default();
        src.local.insert(2, batch);
        assert_eq!(
            seed_once(&enc, &src, &[]).await,
            SeedOutcome::Refused {
                seq: 2,
                code: crate::log_client::rc::PIN_SEED_BAD
            }
        );
    }

    #[test]
    fn unseeded_is_transient_never_a_halt() {
        assert_eq!(
            LogOutcome::from_rc(crate::log_client::rc::PIN_UNSEEDED),
            LogOutcome::Transient(crate::log_client::rc::PIN_UNSEEDED)
        );
    }

    #[test]
    fn the_seed_route_answer_tells_an_old_enclave_from_success() {
        use crate::log_client::seed_pin_answer;
        use serde_json::json;
        assert!(seed_pin_answer(json!({"status": "success"})).unwrap());
        assert!(!seed_pin_answer(json!({"status": "error", "message": "Not found"})).unwrap());
        assert!(seed_pin_answer(json!({"status": "error", "message": "other"})).is_err());
    }

    #[test]
    fn a_record_yields_its_batch_only_at_its_own_seq() {
        let r = crate::log_store::LogRecord {
            seq: 11,
            chain_hash: [3u8; 32],
            market_id: 0,
            batch: b"batch bytes".to_vec(),
            quote_blob: Vec::new(),
            side_blobs: Vec::new(),
            sig_bundle: Vec::new(),
        };
        let bytes = crate::log_store::encode_record(&r).unwrap();
        assert_eq!(batch_of_record(&bytes, 11), Some(b"batch bytes".to_vec()));
        assert_eq!(batch_of_record(&bytes, 12), None);
        assert_eq!(batch_of_record(b"garbage", 11), None);
    }
}
