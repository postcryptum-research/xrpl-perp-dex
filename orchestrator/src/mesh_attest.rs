//! Peer-mesh attestation freshness: the orchestrator half of the challenge-response.
//!
//! The enclave owns the security decision (it issues the nonce, binds it into
//! the quote, admits the quote once). This module only keeps the host-side
//! bookkeeping that stops the mesh from doing pointless or abusive work:
//!
//! * `Outstanding` — the challenges THIS node issued and is waiting on. A
//!   `Response` is passed to the enclave only if it answers one of them, so a
//!   peer cannot make us run quote verification on arbitrary input. An entry is
//!   removed only when verification succeeds (a bad response does not cancel a
//!   genuine peer's challenge — the enclave has the same rule).
//! * `RateGate` — at most one action per key per interval: one challenge per
//!   peer, one quote per challenger. Quote generation is expensive, and the
//!   challenge topic is open to every mesh peer.
//!
//! Both are bounded; the oldest entry is dropped when full.

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// How long a challenge we issued stays answerable here. Mirrors the
/// enclave's `MESH_CHALLENGE_TTL_SEC` (the enclave is the authority; this only
/// drops stale bookkeeping).
pub const CHALLENGE_TTL: Duration = Duration::from_secs(120);
/// Minimum spacing between two challenges to the same peer, and between two
/// quotes produced for the same challenger. Announces arrive every 240 s.
pub const MIN_INTERVAL: Duration = Duration::from_secs(30);
/// Upper bound on tracked keys (peers / challengers) per table.
pub const MAX_ENTRIES: usize = 256;

/// (peer pubkey, shard, group), hex lowercased.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PeerKey {
    pub peer_pubkey: String,
    pub shard_id: u32,
    pub group_id: String,
}

impl PeerKey {
    pub fn new(peer_pubkey: &str, shard_id: u32, group_id: &str) -> Self {
        Self {
            peer_pubkey: norm(peer_pubkey),
            shard_id,
            group_id: norm(group_id),
        }
    }
}

/// Lowercase, no `0x`.
pub fn norm(hex: &str) -> String {
    hex.trim_start_matches("0x").to_ascii_lowercase()
}

/// Challenges this node issued, awaiting the peer's response. Keyed by the
/// peer identity the challenge is for: [`PeerKey`] for the mesh quote, or the
/// member key of `member_attest`.
pub struct Outstanding<K = PeerKey> {
    open: HashMap<K, (String, Instant)>,
}

impl<K> Default for Outstanding<K> {
    fn default() -> Self {
        Self {
            open: HashMap::new(),
        }
    }
}

impl<K: Clone + Eq + std::hash::Hash> Outstanding<K> {
    /// Record a newly issued challenge; replaces any earlier one for the same
    /// peer (the enclave does the same).
    pub fn record(&mut self, key: K, nonce: &str, now: Instant) {
        self.open
            .retain(|_, (_, at)| now.saturating_duration_since(*at) <= CHALLENGE_TTL);
        if self.open.len() >= MAX_ENTRIES && !self.open.contains_key(&key) {
            if let Some(oldest) = self
                .open
                .iter()
                .min_by_key(|(_, (_, at))| *at)
                .map(|(k, _)| k.clone())
            {
                self.open.remove(&oldest);
            }
        }
        self.open.insert(key, (norm(nonce), now));
    }

    /// Does this response answer an open, unexpired challenge of ours?
    pub fn answers(&self, key: &K, nonce: &str, now: Instant) -> bool {
        match self.open.get(key) {
            Some((n, at)) => {
                *n == norm(nonce) && now.saturating_duration_since(*at) <= CHALLENGE_TTL
            }
            None => false,
        }
    }

    /// The enclave admitted the response: close the challenge.
    pub fn complete(&mut self, key: &K, nonce: &str) {
        if matches!(self.open.get(key), Some((n, _)) if *n == norm(nonce)) {
            self.open.remove(key);
        }
    }
}

/// At most one action per key per `MIN_INTERVAL`.
#[derive(Default)]
pub struct RateGate {
    last: HashMap<String, Instant>,
}

impl RateGate {
    /// True (and the action is recorded) if `key` may act now.
    pub fn allow(&mut self, key: &str, now: Instant) -> bool {
        if let Some(at) = self.last.get(key) {
            if now.saturating_duration_since(*at) < MIN_INTERVAL {
                return false;
            }
        }
        if self.last.len() >= MAX_ENTRIES && !self.last.contains_key(key) {
            self.last
                .retain(|_, at| now.saturating_duration_since(*at) < MIN_INTERVAL);
            if self.last.len() >= MAX_ENTRIES {
                return false; // full of live keys: refuse rather than grow
            }
        }
        self.last.insert(key.to_string(), now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(pk: &str) -> PeerKey {
        PeerKey::new(pk, 0, &"ab".repeat(32))
    }

    #[test]
    fn response_must_answer_our_open_challenge() {
        let t0 = Instant::now();
        let mut o = Outstanding::default();
        let k = key("02aa");
        assert!(!o.answers(&k, "n1", t0), "nothing issued -> not an answer");
        o.record(k.clone(), "N1", t0);
        assert!(o.answers(&k, "0xn1", t0), "case/0x-insensitive match");
        assert!(!o.answers(&k, "n2", t0), "wrong nonce");
        assert!(!o.answers(&key("02bb"), "n1", t0), "other peer");
        assert!(
            !o.answers(&PeerKey::new("02aa", 1, &"ab".repeat(32)), "n1", t0),
            "other shard"
        );
        assert!(o.answers(&k, "n1", t0 + CHALLENGE_TTL), "at TTL");
        assert!(
            !o.answers(&k, "n1", t0 + CHALLENGE_TTL + Duration::from_secs(1)),
            "past TTL"
        );
    }

    #[test]
    fn only_success_closes_and_reissue_supersedes() {
        let t0 = Instant::now();
        let mut o = Outstanding::default();
        let k = key("02aa");
        o.record(k.clone(), "n1", t0);
        o.complete(&k, "n2"); // a non-matching completion does nothing
        assert!(o.answers(&k, "n1", t0));
        o.complete(&k, "n1");
        assert!(!o.answers(&k, "n1", t0), "single use");
        o.record(k.clone(), "n1", t0);
        o.record(k.clone(), "n3", t0);
        assert!(!o.answers(&k, "n1", t0), "superseded");
        assert!(o.answers(&k, "n3", t0));
    }

    #[test]
    fn outstanding_is_bounded() {
        let t0 = Instant::now();
        let mut o = Outstanding::default();
        for i in 0..(MAX_ENTRIES + 10) {
            o.record(
                key(&format!("{i:04x}")),
                "n",
                t0 + Duration::from_millis(i as u64),
            );
        }
        assert_eq!(o.open.len(), MAX_ENTRIES);
        assert!(
            !o.answers(&key("0000"), "n", t0 + Duration::from_secs(1)),
            "oldest dropped"
        );
    }

    #[test]
    fn rate_gate_spaces_actions_per_key() {
        let t0 = Instant::now();
        let mut g = RateGate::default();
        assert!(g.allow("a", t0));
        assert!(!g.allow("a", t0 + Duration::from_secs(1)), "too soon");
        assert!(
            g.allow("b", t0 + Duration::from_secs(1)),
            "independent keys"
        );
        assert!(g.allow("a", t0 + MIN_INTERVAL), "after the interval");
    }

    #[test]
    fn rate_gate_is_bounded() {
        let t0 = Instant::now();
        let mut g = RateGate::default();
        for i in 0..MAX_ENTRIES {
            assert!(g.allow(&format!("k{i}"), t0));
        }
        assert!(
            !g.allow("fresh", t0),
            "full of live keys -> refuse, never grow"
        );
        assert!(g.allow("fresh", t0 + MIN_INTERVAL), "stale keys are pruned");
    }
}
