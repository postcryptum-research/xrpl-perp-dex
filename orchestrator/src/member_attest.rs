//! Signer-set member attestation: the orchestrator half.
//!
//! A node's enclave consents to a signer set (and founds one at genesis) only if
//! every member it would newly admit has a live *attested-member record* in that
//! enclave. The record says that the newcomer's enclave proved, over DCAP, that
//! it holds the key of the newcomer's XRPL AccountID. The enclave owns every
//! security decision: it issues the nonce, makes and checks the quote, keeps the
//! record and applies the gate. This module only moves messages over the mesh
//! (topic `peer_quote`) and checks early, so an operator gets a clear message
//! before a membership change is attempted:
//!
//! ```text
//!  holder H                                      verifier V
//!  MemberAnnounce{escrow, account_id, pk}  ──▶   member-challenge(escrow, account_id) -> nonce
//!  attestation-quote(member_id_nonce,      ◀──   MemberChallenge{nonce, ...}
//!     shard, group, nonce, pool address)
//!  MemberResponse{quote, ...}              ──▶   verify-member-quote(...) -> record
//! ```
//!
//! H re-announces every [`ANNOUNCE_INTERVAL`] (well inside the enclave's
//! one-hour record lifetime) and as soon as a new mesh connection appears, so a
//! node that just joined is attested by the others and attests them. The same
//! gate applies when a node joins an existing set: the join brain imports the
//! set only once its enclave holds a record for every other member
//! (`bootstrap_join`).
//!
//! A record is keyed by the verifier's context: the verifier's shard and the
//! escrow's member group ([`member_group`]). The verifier names that context in
//! its challenge and verifies against it; the holder quotes for it. Values a
//! peer sends back are never trusted for it. The date the DCAP collateral is
//! checked at is chosen in one place ([`now_ts`]).

use std::time::{Duration, Instant};

use anyhow::Result;
use async_trait::async_trait;
use tracing::{debug, info, warn};

use crate::mesh_attest::{norm, Outstanding, RateGate};
use crate::p2p::PeerQuoteMessage;
use crate::pool_path_a_client::{MemberLookup, PoolPathAClient};

/// How often a node re-announces its signing account. The enclave keeps an
/// attested-member record for one hour; three refreshes fit inside that.
pub const ANNOUNCE_INTERVAL: Duration = Duration::from_secs(1200);
/// How often the announcer checks for a new mesh connection.
pub const ANNOUNCE_POLL: Duration = Duration::from_secs(15);
/// Minimum spacing between two announces triggered by new connections.
pub const ANNOUNCE_MIN_SPACING: Duration = Duration::from_secs(30);

/// `(escrow, account_id)`, 20-byte hex each, lowercase, no `0x`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MemberKey {
    pub escrow: String,
    pub account_id: String,
}

impl MemberKey {
    pub fn new(escrow: &str, account_id: &str) -> Self {
        Self {
            escrow: norm(escrow),
            account_id: norm(account_id),
        }
    }
}

/// This node's own signing account.
#[derive(Debug, Clone)]
pub struct LocalMember {
    /// The XRPL AccountID of this node's escrow signing key, 20-byte hex.
    pub account_id: String,
    /// The pool address of that key in the local enclave, 20-byte hex. The
    /// enclave resolves it to the pool account and derives the AccountID itself.
    pub pool_address: String,
}

impl LocalMember {
    pub fn new(account_id: &[u8; 20], pool_address: &str) -> Self {
        Self {
            account_id: hex::encode(account_id),
            pool_address: norm(pool_address),
        }
    }
}

/// The member group of an escrow: `SHA-256("xperp/member-group/v1|" || escrow)`,
/// over the 20 raw escrow bytes, as 32-byte hex. The enclave keeps and reads
/// member records only under this group, so a quote must bind exactly it.
pub fn member_group(escrow: &[u8; 20]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"xperp/member-group/v1|");
    h.update(escrow);
    hex::encode(h.finalize())
}

/// The date the enclave checks DCAP collateral against when it verifies a member
/// quote. The enclave ages its records on its own attested ledger clock, not on this.
pub fn now_ts() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The enclave calls this module makes. Implemented by [`PoolPathAClient`].
#[async_trait]
pub trait MemberEnclave: Send + Sync {
    async fn ecdh_pubkey(&self) -> Result<String>;
    async fn challenge(&self, escrow: &str, account_id: &str) -> Result<Option<String>>;
    async fn quote(
        &self,
        shard_id: u32,
        group_id: &str,
        nonce: &str,
        pool_address: &str,
    ) -> Result<String>;
    #[allow(clippy::too_many_arguments)]
    async fn verify(
        &self,
        quote: &str,
        peer_pubkey: &str,
        shard_id: u32,
        group_id: &str,
        escrow: &str,
        account_id: &str,
        now_ts: u64,
        nonce: &str,
    ) -> Result<Option<String>>;
    async fn lookup(&self, escrow: &str, account_id: &str) -> Result<MemberLookup>;
}

#[async_trait]
impl MemberEnclave for PoolPathAClient {
    async fn ecdh_pubkey(&self) -> Result<String> {
        PoolPathAClient::ecdh_pubkey(self).await
    }
    async fn challenge(&self, escrow: &str, account_id: &str) -> Result<Option<String>> {
        self.attest_member_challenge(escrow, account_id).await
    }
    async fn quote(
        &self,
        shard_id: u32,
        group_id: &str,
        nonce: &str,
        pool_address: &str,
    ) -> Result<String> {
        self.attestation_quote_member_nonce(shard_id, group_id, nonce, pool_address)
            .await
    }
    async fn verify(
        &self,
        quote: &str,
        peer_pubkey: &str,
        shard_id: u32,
        group_id: &str,
        escrow: &str,
        account_id: &str,
        now_ts: u64,
        nonce: &str,
    ) -> Result<Option<String>> {
        self.attest_verify_member_quote(
            quote,
            peer_pubkey,
            shard_id,
            group_id,
            escrow,
            account_id,
            now_ts,
            nonce,
        )
        .await
    }
    async fn lookup(&self, escrow: &str, account_id: &str) -> Result<MemberLookup> {
        self.attest_member_lookup(escrow, account_id).await
    }
}

fn is_hex_len(s: &str, bytes: usize) -> bool {
    s.len() == bytes * 2 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The member-attestation state machine of one node: answers challenges for its
/// own account and verifies other nodes' answers to its challenges.
pub struct MemberAttestor<E> {
    enclave: E,
    /// The escrow this node serves, 20-byte hex. Announces for another escrow
    /// are ignored.
    escrow: String,
    /// This node's shard: the shard its enclave keys member records under.
    shard_id: u32,
    /// [`member_group`] of `escrow`.
    group_id: String,
    /// `None` when this node has no signing account configured: it still
    /// verifies others, but never announces or answers.
    local: Option<LocalMember>,
    outstanding: Outstanding<MemberKey>,
    challenge_gate: RateGate,
    quote_gate: RateGate,
}

impl<E: MemberEnclave> MemberAttestor<E> {
    /// `shard_id` is the shard of `enclave` (the one its records are keyed by).
    pub fn new(enclave: E, escrow: &[u8; 20], shard_id: u32, local: Option<LocalMember>) -> Self {
        Self {
            enclave,
            escrow: hex::encode(escrow),
            shard_id,
            group_id: member_group(escrow),
            local,
            outstanding: Outstanding::default(),
            challenge_gate: RateGate::default(),
            quote_gate: RateGate::default(),
        }
    }

    /// This node's announce, if it has a signing account.
    pub async fn announce(&self, now_ts: u64) -> Option<PeerQuoteMessage> {
        let local = self.local.as_ref()?;
        let pk = match self.enclave.ecdh_pubkey().await {
            Ok(pk) => norm(&pk),
            Err(e) => {
                warn!("member attest: local ecdh_pubkey failed: {:#}", e);
                return None;
            }
        };
        Some(PeerQuoteMessage::MemberAnnounce {
            escrow: self.escrow.clone(),
            account_id: local.account_id.clone(),
            peer_pubkey: pk,
            shard_id: self.shard_id,
            group_id: self.group_id.clone(),
            timestamp: now_ts,
        })
    }

    /// Handle one inbound member message; returns the message to publish, if any.
    /// Non-member variants are ignored (they belong to the mesh attestation).
    pub async fn on_message(
        &mut self,
        msg: PeerQuoteMessage,
        now_ts: u64,
        now: Instant,
    ) -> Option<PeerQuoteMessage> {
        match msg {
            PeerQuoteMessage::MemberAnnounce {
                escrow,
                account_id,
                peer_pubkey,
                // The verifier challenges for its own context, whatever the announce says.
                shard_id: _,
                group_id: _,
                timestamp: _,
            } => {
                let key = MemberKey::new(&escrow, &account_id);
                if key.escrow != self.escrow || !is_hex_len(&key.account_id, 20) {
                    return None;
                }
                if self
                    .local
                    .as_ref()
                    .is_some_and(|l| l.account_id == key.account_id)
                {
                    return None; // our own announce
                }
                let gate_key = format!("{}/{}", key.escrow, key.account_id);
                if !self.challenge_gate.allow(&gate_key, now) {
                    return None;
                }
                let nonce = match self.enclave.challenge(&key.escrow, &key.account_id).await {
                    Ok(Some(n)) => norm(&n),
                    Ok(None) => {
                        debug!("member attest: local enclave records no members; announce ignored");
                        return None;
                    }
                    Err(e) => {
                        warn!(account_id = %key.account_id, "member attest: challenge issue failed: {:#}", e);
                        return None;
                    }
                };
                let my_pk = match self.enclave.ecdh_pubkey().await {
                    Ok(pk) => norm(&pk),
                    Err(e) => {
                        warn!("member attest: local ecdh_pubkey failed: {:#}", e);
                        return None;
                    }
                };
                self.outstanding.record(key.clone(), &nonce, now);
                Some(PeerQuoteMessage::MemberChallenge {
                    verifier_pubkey: my_pk,
                    escrow: key.escrow,
                    account_id: key.account_id,
                    peer_pubkey: norm(&peer_pubkey),
                    shard_id: self.shard_id,
                    group_id: self.group_id.clone(),
                    nonce,
                })
            }
            PeerQuoteMessage::MemberChallenge {
                verifier_pubkey,
                escrow,
                account_id,
                peer_pubkey,
                shard_id,
                group_id,
                nonce,
            } => {
                let local = self.local.as_ref()?;
                let key = MemberKey::new(&escrow, &account_id);
                if key.escrow != self.escrow || key.account_id != local.account_id {
                    return None; // not for our account
                }
                let nonce = norm(&nonce);
                if !is_hex_len(&nonce, 32) {
                    warn!("member attest: malformed challenge nonce dropped");
                    return None;
                }
                let group_id = norm(&group_id);
                if group_id != self.group_id {
                    // A quote for any other group makes a record no gate reads.
                    debug!("member attest: challenge for another member group dropped");
                    return None;
                }
                let my_pk = match self.enclave.ecdh_pubkey().await {
                    Ok(pk) => norm(&pk),
                    Err(e) => {
                        warn!("member attest: local ecdh_pubkey failed: {:#}", e);
                        return None;
                    }
                };
                if norm(&peer_pubkey) != my_pk {
                    return None; // addressed to another holder of a stale identity
                }
                let verifier_pubkey = norm(&verifier_pubkey);
                if !self.quote_gate.allow(&verifier_pubkey, now) {
                    debug!(verifier = %verifier_pubkey, "member attest: challenge rate-limited");
                    return None;
                }
                let pool_address = local.pool_address.clone();
                let quote = match self
                    .enclave
                    .quote(shard_id, &group_id, &nonce, &pool_address)
                    .await
                {
                    Ok(q) => q,
                    Err(e) => {
                        warn!("member attest: member-id quote failed: {:#}", e);
                        return None;
                    }
                };
                Some(PeerQuoteMessage::MemberResponse {
                    verifier_pubkey,
                    escrow: key.escrow,
                    account_id: key.account_id,
                    peer_pubkey: my_pk,
                    shard_id,
                    group_id,
                    nonce,
                    quote,
                })
            }
            PeerQuoteMessage::MemberResponse {
                verifier_pubkey,
                escrow,
                account_id,
                peer_pubkey,
                shard_id,
                group_id,
                nonce,
                quote,
            } => {
                let key = MemberKey::new(&escrow, &account_id);
                if shard_id != self.shard_id || norm(&group_id) != self.group_id {
                    return None; // quoted for a context other than the one we asked for
                }
                if !self.outstanding.answers(&key, &nonce, now) {
                    return None; // not an answer to a challenge of ours
                }
                match self.enclave.ecdh_pubkey().await {
                    Ok(pk) if norm(&pk) == norm(&verifier_pubkey) => {}
                    Ok(_) => return None,
                    Err(e) => {
                        warn!("member attest: local ecdh_pubkey failed: {:#}", e);
                        return None;
                    }
                }
                let nonce = norm(&nonce);
                match self
                    .enclave
                    .verify(
                        &quote,
                        &norm(&peer_pubkey),
                        self.shard_id,
                        &self.group_id,
                        &key.escrow,
                        &key.account_id,
                        now_ts,
                        &nonce,
                    )
                    .await
                {
                    Ok(Some(mre)) => {
                        self.outstanding.complete(&key, &nonce);
                        info!(account_id = %key.account_id, mrenclave = %mre, "attested signer-set member");
                    }
                    Ok(None) => {
                        warn!(account_id = %key.account_id, "member quote refused by the local enclave")
                    }
                    Err(e) => {
                        warn!(account_id = %key.account_id, "member quote verify error: {:#}", e)
                    }
                }
                None
            }
            _ => None,
        }
    }
}

/// The members a node would newly admit: in `proposed`, not in `current`, and
/// not this node's own account. Order of `proposed`, no duplicates.
pub fn newcomers(
    proposed: &[[u8; 20]],
    current: &[[u8; 20]],
    own: Option<&[u8; 20]>,
) -> Vec<[u8; 20]> {
    let mut out: Vec<[u8; 20]> = Vec::new();
    for a in proposed {
        if current.contains(a) || own == Some(a) || out.contains(a) {
            continue;
        }
        out.push(*a);
    }
    out
}

/// Early check before a membership change or genesis: every newcomer has a live
/// attested-member record in the LOCAL enclave. Only a definite "not attested"
/// refuses; an enclave without the feature, or a lookup that fails in transport,
/// is logged and passes, because the enclave applies the same gate itself.
/// `render` turns an AccountID into the text shown to the operator.
pub async fn precheck_newcomers<E: MemberEnclave + ?Sized>(
    enclave: &E,
    escrow: &[u8; 20],
    newcomers: &[[u8; 20]],
    render: impl Fn(&[u8; 20]) -> String,
) -> Result<()> {
    let escrow_hex = hex::encode(escrow);
    let mut missing = Vec::new();
    for a in newcomers {
        match enclave.lookup(&escrow_hex, &hex::encode(a)).await {
            Ok(MemberLookup::Attested { .. }) => {}
            Ok(MemberLookup::NotAttested { rc }) => {
                missing.push(format!("{} (rc {rc})", render(a)))
            }
            Ok(MemberLookup::Unsupported) => {
                warn!(
                    "member attest: local enclave has no member records; skipping the early check"
                );
                return Ok(());
            }
            Err(e) => {
                warn!(account = %render(a), "member attest: lookup failed ({:#}); the enclave will decide", e);
            }
        }
    }
    if missing.is_empty() {
        Ok(())
    } else {
        anyhow::bail!(
            "the local enclave holds no live attestation for {}: these members' enclaves have not \
             proven to this node that they hold their signing keys. Bring their nodes onto the \
             mesh (they announce every {} s and on connect) and retry once this node's log shows \
             \"attested signer-set member\" for each",
            missing.join(", "),
            ANNOUNCE_INTERVAL.as_secs()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    const ESCROW: [u8; 20] = [0xe0; 20];
    const ME: [u8; 20] = [0x01; 20];
    const PEER: [u8; 20] = [0x02; 20];

    #[derive(Default)]
    struct Mock {
        pk: String,
        supported: bool,
        /// account_id hex -> attested
        records: Mutex<Vec<String>>,
        verify_ok: bool,
        calls: Mutex<Vec<String>>,
        lookup_err: bool,
    }

    impl Mock {
        fn new(pk: &str) -> Self {
            Self {
                pk: pk.into(),
                supported: true,
                verify_ok: true,
                ..Default::default()
            }
        }
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl MemberEnclave for Mock {
        async fn ecdh_pubkey(&self) -> Result<String> {
            Ok(format!("0x{}", self.pk.to_uppercase()))
        }
        async fn challenge(&self, e: &str, a: &str) -> Result<Option<String>> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("challenge {e} {a}"));
            Ok(self.supported.then(|| "AB".repeat(32)))
        }
        async fn quote(&self, s: u32, g: &str, n: &str, p: &str) -> Result<String> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("quote {s} {g} {n} {p}"));
            Ok("q".into())
        }
        async fn verify(
            &self,
            q: &str,
            pk: &str,
            s: u32,
            g: &str,
            e: &str,
            a: &str,
            _t: u64,
            n: &str,
        ) -> Result<Option<String>> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("verify {q} {pk} {s} {g} {e} {a} {n}"));
            if self.verify_ok {
                self.records.lock().unwrap().push(a.into());
                Ok(Some("3a".repeat(32)))
            } else {
                Ok(None)
            }
        }
        async fn lookup(&self, _e: &str, a: &str) -> Result<MemberLookup> {
            if self.lookup_err {
                anyhow::bail!("connection refused");
            }
            if !self.supported {
                return Ok(MemberLookup::Unsupported);
            }
            Ok(if self.records.lock().unwrap().iter().any(|r| r == a) {
                MemberLookup::Attested {
                    mrenclave: "3a".repeat(32),
                }
            } else {
                MemberLookup::NotAttested { rc: -472 }
            })
        }
    }

    fn pk(b: &str) -> String {
        "02".to_string() + &b.repeat(32)
    }

    fn holder() -> MemberAttestor<Mock> {
        MemberAttestor::new(
            Mock::new(&pk("bb")),
            &ESCROW,
            0,
            Some(LocalMember::new(
                &PEER,
                "0x0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B",
            )),
        )
    }

    fn verifier() -> MemberAttestor<Mock> {
        MemberAttestor::new(
            Mock::new(&pk("aa")),
            &ESCROW,
            0,
            Some(LocalMember::new(&ME, &"0a".repeat(20))),
        )
    }

    #[tokio::test]
    async fn full_round_records_the_member() {
        let t = Instant::now();
        let mut v = verifier();
        let mut h = holder();
        let ann = h.announce(9).await.expect("holder announces");
        let ch = v.on_message(ann, 9, t).await.expect("verifier challenges");
        match &ch {
            PeerQuoteMessage::MemberChallenge {
                verifier_pubkey,
                peer_pubkey,
                nonce,
                account_id,
                ..
            } => {
                assert_eq!(verifier_pubkey, &pk("aa"));
                assert_eq!(peer_pubkey, &pk("bb"));
                assert_eq!(nonce, &"ab".repeat(32));
                assert_eq!(account_id, &hex::encode(PEER));
            }
            other => panic!("expected a challenge, got {}", other.kind()),
        }
        let resp = h.on_message(ch, 9, t).await.expect("holder answers");
        assert!(
            h.enclave.calls()[0].ends_with(&"0b".repeat(20)),
            "the holder quotes for its pool address: {:?}",
            h.enclave.calls()
        );
        assert!(v.on_message(resp.clone(), 9, t).await.is_none());
        assert_eq!(*v.enclave.records.lock().unwrap(), vec![hex::encode(PEER)]);
        let verify = v
            .enclave
            .calls()
            .into_iter()
            .find(|c| c.starts_with("verify"))
            .unwrap();
        assert_eq!(
            verify,
            format!(
                "verify q {} 0 {} {} {} {}",
                pk("bb"),
                member_group(&ESCROW),
                hex::encode(ESCROW),
                hex::encode(PEER),
                "ab".repeat(32)
            )
        );
        // Single use: a replay of the same response is not passed to the enclave again.
        let n_before = v.enclave.calls().len();
        assert!(v.on_message(resp, 9, t).await.is_none());
        assert_eq!(v.enclave.calls().len(), n_before);
    }

    #[tokio::test]
    async fn announces_for_another_escrow_or_ourselves_are_ignored() {
        let t = Instant::now();
        let mut v = verifier();
        let other = PeerQuoteMessage::MemberAnnounce {
            escrow: "ee".repeat(20),
            account_id: hex::encode(PEER),
            peer_pubkey: pk("bb"),
            shard_id: 0,
            group_id: member_group(&ESCROW),
            timestamp: 0,
        };
        assert!(v.on_message(other, 0, t).await.is_none());
        let own = v.announce(0).await.unwrap();
        assert!(v.on_message(own, 0, t).await.is_none());
        assert!(v.enclave.calls().is_empty(), "no challenge issued");
    }

    #[tokio::test]
    async fn challenges_for_another_account_or_identity_are_not_answered() {
        let t = Instant::now();
        let mut h = holder();
        let mk = |account: &[u8; 20], peer: &str| PeerQuoteMessage::MemberChallenge {
            verifier_pubkey: pk("aa"),
            escrow: hex::encode(ESCROW),
            account_id: hex::encode(account),
            peer_pubkey: peer.into(),
            shard_id: 0,
            group_id: member_group(&ESCROW),
            nonce: "ab".repeat(32),
        };
        assert!(h.on_message(mk(&ME, &pk("bb")), 0, t).await.is_none());
        assert!(h.on_message(mk(&PEER, &pk("cc")), 0, t).await.is_none());
        let bad_nonce = PeerQuoteMessage::MemberChallenge {
            verifier_pubkey: pk("aa"),
            escrow: hex::encode(ESCROW),
            account_id: hex::encode(PEER),
            peer_pubkey: pk("bb"),
            shard_id: 0,
            group_id: member_group(&ESCROW),
            nonce: "zz".into(),
        };
        assert!(h.on_message(bad_nonce, 0, t).await.is_none());
        assert!(h.enclave.calls().is_empty(), "no quote made");
        // A node without a signing account never answers.
        let mut none = MemberAttestor::new(Mock::new(&pk("bb")), &ESCROW, 0, None);
        assert!(none.on_message(mk(&PEER, &pk("bb")), 0, t).await.is_none());
        assert!(none.announce(0).await.is_none());
    }

    #[tokio::test]
    async fn unsolicited_or_misaddressed_responses_are_dropped() {
        let t = Instant::now();
        let mut v = verifier();
        let resp = |verifier_pk: String, nonce: &str| PeerQuoteMessage::MemberResponse {
            verifier_pubkey: verifier_pk,
            escrow: hex::encode(ESCROW),
            account_id: hex::encode(PEER),
            peer_pubkey: pk("bb"),
            shard_id: 0,
            group_id: member_group(&ESCROW),
            nonce: nonce.into(),
            quote: "q".into(),
        };
        assert!(v
            .on_message(resp(pk("aa"), &"ab".repeat(32)), 0, t)
            .await
            .is_none());
        // Now open a challenge, then answer it with the wrong nonce / wrong addressee.
        let ann = holder().announce(0).await.unwrap();
        v.on_message(ann, 0, t).await.unwrap();
        assert!(v
            .on_message(resp(pk("aa"), &"cd".repeat(32)), 0, t)
            .await
            .is_none());
        assert!(v
            .on_message(resp(pk("cc"), &"ab".repeat(32)), 0, t)
            .await
            .is_none());
        assert!(
            !v.enclave.calls().iter().any(|c| c.starts_with("verify")),
            "nothing reached the enclave's verifier"
        );
    }

    #[tokio::test]
    async fn a_refused_quote_keeps_the_challenge_open() {
        let t = Instant::now();
        let mut v = verifier();
        v.enclave.verify_ok = false;
        let mut h = holder();
        let ch = v
            .on_message(h.announce(0).await.unwrap(), 0, t)
            .await
            .unwrap();
        let resp = h.on_message(ch, 0, t).await.unwrap();
        assert!(v.on_message(resp.clone(), 0, t).await.is_none());
        v.enclave.verify_ok = true;
        assert!(v.on_message(resp, 0, t).await.is_none());
        assert_eq!(*v.enclave.records.lock().unwrap(), vec![hex::encode(PEER)]);
    }

    #[tokio::test]
    async fn an_older_enclave_issues_no_challenge() {
        let t = Instant::now();
        let mut v = verifier();
        v.enclave.supported = false;
        let ann = holder().announce(0).await.unwrap();
        assert!(v.on_message(ann, 0, t).await.is_none());
    }

    #[tokio::test]
    async fn announces_are_rate_limited_per_account() {
        let t = Instant::now();
        let mut v = verifier();
        let h = holder();
        assert!(v
            .on_message(h.announce(0).await.unwrap(), 0, t)
            .await
            .is_some());
        assert!(v
            .on_message(h.announce(0).await.unwrap(), 0, t + Duration::from_secs(1))
            .await
            .is_none());
        assert!(v
            .on_message(
                h.announce(0).await.unwrap(),
                0,
                t + crate::mesh_attest::MIN_INTERVAL
            )
            .await
            .is_some());
    }

    #[test]
    fn member_group_matches_the_enclave_derivation() {
        // SHA-256("xperp/member-group/v1|" || escrow), computed independently with hashlib.
        assert_eq!(
            member_group(&[0xe0; 20]),
            "acb702c4b0b9bb7599986904605951b58d90668aea8bccdba21077fe82ea5a78"
        );
        let mut e = [0u8; 20];
        for (i, b) in e.iter_mut().enumerate() {
            *b = i as u8 + 1;
        }
        assert_eq!(
            member_group(&e),
            "07edd259518f54973ec679e3d379503144c6031ca64dad874a54eeb8b4c9a2c1"
        );
    }

    #[tokio::test]
    async fn the_verifier_challenges_and_verifies_for_its_own_context() {
        let t = Instant::now();
        let mut v = MemberAttestor::new(Mock::new(&pk("aa")), &ESCROW, 7, None);
        // The announce names another shard and group; the challenge carries the verifier's.
        let ann = PeerQuoteMessage::MemberAnnounce {
            escrow: hex::encode(ESCROW),
            account_id: hex::encode(PEER),
            peer_pubkey: pk("bb"),
            shard_id: 3,
            group_id: "cd".repeat(32),
            timestamp: 0,
        };
        match v.on_message(ann, 0, t).await.expect("challenge") {
            PeerQuoteMessage::MemberChallenge {
                shard_id, group_id, ..
            } => {
                assert_eq!(shard_id, 7);
                assert_eq!(group_id, member_group(&ESCROW));
            }
            other => panic!("expected a challenge, got {}", other.kind()),
        }
        let resp = |shard_id: u32, group_id: String| PeerQuoteMessage::MemberResponse {
            verifier_pubkey: pk("aa"),
            escrow: hex::encode(ESCROW),
            account_id: hex::encode(PEER),
            peer_pubkey: pk("bb"),
            shard_id,
            group_id,
            nonce: "ab".repeat(32),
            quote: "q".into(),
        };
        // A response quoted for another context never reaches the enclave's verifier.
        assert!(v
            .on_message(resp(0, member_group(&ESCROW)), 0, t)
            .await
            .is_none());
        assert!(v.on_message(resp(7, "cd".repeat(32)), 0, t).await.is_none());
        assert!(!v.enclave.calls().iter().any(|c| c.starts_with("verify")));
        assert!(v
            .on_message(resp(7, member_group(&ESCROW)), 0, t)
            .await
            .is_none());
        let verify = v
            .enclave
            .calls()
            .into_iter()
            .find(|c| c.starts_with("verify"))
            .expect("verified");
        assert!(
            verify.contains(&format!(" 7 {} ", member_group(&ESCROW))),
            "{verify}"
        );
    }

    #[tokio::test]
    async fn the_holder_quotes_only_for_the_escrow_member_group() {
        let t = Instant::now();
        let mut h = holder();
        let ch = |group_id: String| PeerQuoteMessage::MemberChallenge {
            verifier_pubkey: pk("aa"),
            escrow: hex::encode(ESCROW),
            account_id: hex::encode(PEER),
            peer_pubkey: pk("bb"),
            shard_id: 5,
            group_id,
            nonce: "ab".repeat(32),
        };
        assert!(h.on_message(ch("00".repeat(32)), 0, t).await.is_none());
        assert!(h.enclave.calls().is_empty(), "no quote for another group");
        assert!(h
            .on_message(ch(member_group(&ESCROW)), 0, t)
            .await
            .is_some());
        assert_eq!(
            h.enclave.calls()[0],
            format!(
                "quote 5 {} {} {}",
                member_group(&ESCROW),
                "ab".repeat(32),
                "0b".repeat(20)
            )
        );
    }

    #[test]
    fn newcomers_exclude_current_members_and_self() {
        let (a, b, c) = ([1u8; 20], [2u8; 20], [3u8; 20]);
        assert_eq!(newcomers(&[a, b, c], &[a], Some(&b)), vec![c]);
        assert_eq!(newcomers(&[a, b, c], &[], None), vec![a, b, c], "genesis");
        assert_eq!(
            newcomers(&[a, b, c], &[], Some(&a)),
            vec![b, c],
            "genesis, self excluded"
        );
        assert!(newcomers(&[a, b], &[a, b, c], None).is_empty(), "a removal");
        assert_eq!(newcomers(&[c, c], &[], None), vec![c], "no duplicates");
    }

    #[tokio::test]
    async fn precheck_refuses_only_a_definite_not_attested() {
        let m = Mock::new(&pk("aa"));
        m.records.lock().unwrap().push(hex::encode(PEER));
        let r = |a: &[u8; 20]| format!("r{}", hex::encode(&a[..2]));
        precheck_newcomers(&m, &ESCROW, &[PEER], r).await.unwrap();
        precheck_newcomers(&m, &ESCROW, &[], r).await.unwrap();
        let e = precheck_newcomers(&m, &ESCROW, &[PEER, [9u8; 20]], r)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("r0909 (rc -472)"), "{e}");
        assert!(!e.contains("r0202"), "{e}");

        let mut old = Mock::new(&pk("aa"));
        old.supported = false;
        precheck_newcomers(&old, &ESCROW, &[[9u8; 20]], r)
            .await
            .unwrap();
        let mut down = Mock::new(&pk("aa"));
        down.lookup_err = true;
        precheck_newcomers(&down, &ESCROW, &[[9u8; 20]], r)
            .await
            .unwrap();
    }
}
