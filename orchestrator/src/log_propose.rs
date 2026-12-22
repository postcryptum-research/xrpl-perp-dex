//! #225 G5: set-change proposals (E8 membership epoch, E9 MRENCLAVE allowlist) on their way into the log.
//!
//! Any member takes a proposal (the admin route) and gossips it to the others. Every member keeps it in a
//! small book, so whoever is the producing leader when a batch is cut includes it, also after a leader
//! change. The leader includes the blob AS IS: its authority (the quorum bundle, the governance-key
//! descriptor, the reproducibility proof) is inside the blob and is verified by every member's enclave at
//! apply. The host checks only the framing, so a malformed blob never costs a batch slot.
//!
//! Batch rules:
//! - every E9 goes before the E8, and a batch holds at most one E8, as its LAST entry (the enclave refuses
//!   anything after an E8: the new signer set applies from the next batch);
//! - a batch that carries an E8 carries no orders.
//!
//! A proposal leaves the book when:
//! - the enclave answered it at `add` (accepted or refused: a refused one is never retried, its proposer
//!   re-submits) — on the leader only;
//! - an applied batch carries it (every member, `settle_carried`);
//! - the certified log moved [`SEQ_TTL`] batches past the point where this member first saw it certified
//!   and no batch carried it (every member, `expire_by_log`). This is how a proposal the leader refused,
//!   or could not include, stops being held cluster-wide. It is deterministic: each member drops on the
//!   same rule over the same certified log (its own `final_seq`), never on one node's verdict or on a
//!   message. The leader's refusal is not in the log (a refused entry leaves the batch), so no member
//!   can learn it from the log; what every member does see is the log moving on without it;
//! - the operator drops it on THIS node (`POST /v1/admin/log/proposals/drop`): local only, nothing is
//!   sent to the other members;
//! - the wall-clock [`TTL`] passed (a backstop for a log that does not move).
//!
//! A member that becomes leader while it still holds a copy that is already in the log has it refused by
//! the enclave (its epoch is no longer current + 1) and drops it.

use anyhow::{ensure, Result};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

pub const TYPE_MEMBERSHIP_EPOCH: u8 = 12;
pub const TYPE_ALLOWLIST: u8 = 13;
/// The largest proposal blob the host takes: it travels as hex inside one gossip message (`MAX_GOSSIP_LEN`,
/// 4 KiB). A 3-member E8 with a 2-of-3 bundle is ~470 bytes; this bound fits a set of about a dozen members.
pub const MAX_BLOB: usize = 1800;
/// At most this many proposals are held at once; a full book refuses a new one.
pub const MAX_HELD: usize = 8;
/// A proposal no leader took within this time is dropped.
pub const TTL: Duration = Duration::from_secs(3600);
/// A held proposal that no batch carried while the certified log moved this many batches past the
/// certified seq this member anchored it at is dropped. A leader carries every held E9 and one E8 per
/// batch, so a proposal it holds is in the log within [`MAX_HELD`] batches; twice that leaves room for
/// the gossip reaching the leader a batch late.
pub const SEQ_TTL: u64 = 2 * MAX_HELD as u64;

/// E8: escrow 20 | u32 quorum | u32 count | u64 epoch | prev 32 | count × 24 | u32 bundle_len | bundle |
/// u8 desc_op | desc_member 32 | u32 desc_sigs_len | the governance descriptor signature(s).
const MEMB_FIXED: usize = 20 + 4 + 4 + 8 + 32;
/// E9: op 1 | mrenclave 32 | escrow 20 | u64 epoch | prev 32, then three length-prefixed parts.
const ALLOW_FIXED: usize = 1 + 32 + 20 + 8 + 32;

fn be32(b: &[u8], at: usize) -> usize {
    u32::from_be_bytes(b[at..at + 4].try_into().expect("4 bytes")) as usize
}

/// The framing the enclave requires (perp_log.h), checked before a proposal is held or gossiped.
pub fn check_blob(kind: u8, b: &[u8]) -> Result<()> {
    ensure!(
        !b.is_empty() && b.len() <= MAX_BLOB,
        "blob length {} out of range",
        b.len()
    );
    match kind {
        TYPE_MEMBERSHIP_EPOCH => {
            ensure!(
                b.len() >= MEMB_FIXED + 4,
                "E8 blob shorter than its fixed part"
            );
            let count = be32(b, 24);
            ensure!(
                (1..=32).contains(&count),
                "E8 signer count {count} out of range"
            );
            let set_end = MEMB_FIXED + count * 24;
            ensure!(
                b.len() >= set_end + 4,
                "E8 blob shorter than its signer set"
            );
            let bl = be32(b, set_end);
            ensure!(
                bl >= 8 && b.len() - set_end - 4 >= bl,
                "E8 bundle length does not match the blob"
            );
            // the governance descriptor of the transition: op | member 32 | u32 len | signatures
            let d = set_end + 4 + bl;
            ensure!(
                b.len() - d >= 1 + 32 + 4,
                "E8 blob has no governance descriptor"
            );
            let sl = be32(b, d + 33);
            ensure!(
                b.len() - d - 37 == sl,
                "E8 descriptor signature length does not match the blob"
            );
        }
        TYPE_ALLOWLIST => {
            ensure!(
                b.len() >= ALLOW_FIXED,
                "E9 blob shorter than its fixed part"
            );
            ensure!(
                b[0] == 1 || b[0] == 2,
                "E9 op {} is neither add nor remove",
                b[0]
            );
            let mut off = ALLOW_FIXED;
            let mut lens = [0usize; 3];
            for l in &mut lens {
                ensure!(b.len() - off >= 4, "E9 blob ends inside a length prefix");
                *l = be32(b, off);
                off += 4;
                ensure!(b.len() - off >= *l, "E9 part runs past the blob");
                off += *l;
            }
            ensure!(off == b.len(), "E9 blob has trailing bytes");
            ensure!(lens[0] >= 8, "E9 quorum bundle under 8 bytes");
        }
        k => anyhow::bail!("entry type {k} is not a set-change proposal"),
    }
    Ok(())
}

/// One E9 allowlist operation: the inputs of the enclave's governance step (trusted_mrenclaves_next).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowlistOp {
    /// 1 add, 2 remove
    pub op: u8,
    pub mrenclave: [u8; 32],
    pub escrow: [u8; 20],
    pub proposed_epoch: u64,
    pub prev_allowlist_hash: [u8; 32],
}

/// The E9 side blob, exactly as perp_log.h `PERP_LOG_ALLOWLIST` decodes it:
///   op u8 | mrenclave 32 | escrow 20 | u64 BE proposed_epoch | prev_allowlist_hash 32 |
///   u32 BE len | quorum bundle (>= 8) | u32 BE len | repro bundle (empty for a remove) |
///   u32 BE len | governance descriptor signatures (64-byte ed25519 each)
/// and nothing after. Checked against [`check_blob`] before it is returned.
pub fn encode_allowlist(
    a: &AllowlistOp,
    quorum_bundle: &[u8],
    repro_bundle: &[u8],
    descriptor_sigs: &[u8],
) -> Result<Vec<u8>> {
    let mut b = Vec::with_capacity(
        ALLOW_FIXED + 12 + quorum_bundle.len() + repro_bundle.len() + descriptor_sigs.len(),
    );
    b.push(a.op);
    b.extend_from_slice(&a.mrenclave);
    b.extend_from_slice(&a.escrow);
    b.extend_from_slice(&a.proposed_epoch.to_be_bytes());
    b.extend_from_slice(&a.prev_allowlist_hash);
    for part in [quorum_bundle, repro_bundle, descriptor_sigs] {
        let n = u32::try_from(part.len()).map_err(|_| anyhow::anyhow!("an E9 part is too long"))?;
        b.extend_from_slice(&n.to_be_bytes());
        b.extend_from_slice(part);
    }
    check_blob(TYPE_ALLOWLIST, &b)?;
    Ok(b)
}

/// The log entry for a proposal: header (type, body length 32, big-endian) and the blob's SHA-256.
pub fn entry(kind: u8, blob: &[u8]) -> Vec<u8> {
    let mut e = Vec::with_capacity(5 + 32);
    e.push(kind);
    e.extend_from_slice(&32u32.to_be_bytes());
    e.extend_from_slice(&Sha256::digest(blob));
    e
}

/// A lead entry for the producer: (entry, blob).
pub type LeadEntry = (Vec<u8>, Vec<u8>);

#[derive(Debug, Clone)]
struct Held {
    kind: u8,
    blob: Vec<u8>,
    hash: [u8; 32],
    at: Instant,
    /// The certified seq (`final_seq`) this member first saw while holding it; `SEQ_TTL` counts from here.
    anchor: Option<u64>,
}

/// What `add` did with a proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Added {
    New,
    /// already held: nothing changes (gossip echoes land here)
    Known,
    /// the book is full
    Full,
}

#[derive(Debug, Default)]
pub struct Book {
    held: Vec<Held>,
}

impl Book {
    /// Hold a checked proposal (the caller ran `check_blob`).
    pub fn add(&mut self, kind: u8, blob: Vec<u8>, now: Instant) -> Added {
        self.expire(now);
        let hash: [u8; 32] = Sha256::digest(&blob).into();
        if self.held.iter().any(|h| h.hash == hash) {
            return Added::Known;
        }
        if self.held.len() >= MAX_HELD {
            return Added::Full;
        }
        self.held.push(Held {
            kind,
            blob,
            hash,
            at: now,
            anchor: None,
        });
        Added::New
    }

    fn expire(&mut self, now: Instant) {
        self.held.retain(|h| now.duration_since(h.at) < TTL);
    }

    pub fn len(&self) -> usize {
        self.held.len()
    }

    /// How many proposals are held and not expired at `now` (the expired ones are dropped).
    pub fn live(&mut self, now: Instant) -> usize {
        self.expire(now);
        self.held.len()
    }

    /// The lead entries for the next batch: every held E9 in arrival order, then the oldest E8 (at most
    /// one, last). Returns (entry, blob) pairs and whether an E8 is among them (then the batch takes no
    /// orders).
    pub fn for_batch(&mut self, now: Instant) -> (Vec<LeadEntry>, bool) {
        self.expire(now);
        let mut out: Vec<LeadEntry> = self
            .held
            .iter()
            .filter(|h| h.kind == TYPE_ALLOWLIST)
            .map(|h| (entry(h.kind, &h.blob), h.blob.clone()))
            .collect();
        let e8 = self.held.iter().find(|h| h.kind == TYPE_MEMBERSHIP_EPOCH);
        if let Some(h) = e8 {
            out.push((entry(h.kind, &h.blob), h.blob.clone()));
        }
        (out, e8.is_some())
    }

    /// A batch this member applied carried these side blobs (the record's framed section): every held
    /// proposal among them is in the log and leaves the book. Without this only the leader settled a
    /// proposal; the other members kept their copies until the TTL. Returns how many left.
    pub fn settle_carried(&mut self, side_blobs: &[u8]) -> usize {
        if self.held.is_empty() {
            return 0;
        }
        let before = self.held.len();
        if let Ok(blobs) = crate::log_entry::split_side_blobs(side_blobs) {
            for b in blobs {
                self.settle(&b);
            }
        }
        before - self.held.len()
    }

    /// The deterministic drop (see the module doc): `final_seq` is this member's certified seq (every
    /// stored batch up to it has a quorum certificate). A held proposal is anchored at the first
    /// certified seq seen after it was taken; once `final_seq` reaches anchor + [`SEQ_TTL`] and no batch
    /// carried it (a carried one already left), it is dropped. With no certified seq yet nothing moves.
    /// Returns the (kind, blob SHA-256) of every dropped proposal.
    pub fn expire_by_log(&mut self, final_seq: Option<u64>) -> Vec<(u8, [u8; 32])> {
        let Some(fin) = final_seq else {
            return Vec::new();
        };
        let mut gone = Vec::new();
        self.held.retain_mut(|h| {
            let a = *h.anchor.get_or_insert(fin);
            if fin.saturating_sub(a) >= SEQ_TTL {
                gone.push((h.kind, h.hash));
                false
            } else {
                true
            }
        });
        gone
    }

    /// The operator's local drop: the proposal with this blob SHA-256, or every one (`None`). Affects
    /// this node's book only. Returns how many left.
    pub fn drop_local(&mut self, hash: Option<&[u8; 32]>) -> usize {
        let before = self.held.len();
        match hash {
            Some(x) => self.held.retain(|h| &h.hash != x),
            None => self.held.clear(),
        }
        before - self.held.len()
    }

    /// The (kind, blob SHA-256) of every held proposal, in arrival order.
    #[cfg(test)]
    pub fn held(&self) -> Vec<(u8, [u8; 32])> {
        self.held.iter().map(|h| (h.kind, h.hash)).collect()
    }

    /// The enclave answered this blob at `add` (accepted or refused): it leaves the book.
    pub fn settle(&mut self, blob: &[u8]) {
        let hash: [u8; 32] = Sha256::digest(blob).into();
        self.held.retain(|h| h.hash != hash);
    }
}

/// A proposal handed to this node's log loop by the admin route, and where its answer goes.
#[derive(Debug)]
pub struct Local {
    pub kind: u8,
    pub blob: Vec<u8>,
    pub reply: tokio::sync::oneshot::Sender<Added>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ProposeBody {
    /// 12 = E8 membership epoch, 13 = E9 MRENCLAVE allowlist
    kind: u8,
    /// the side blob, hex (the enclave's layout, perp_log.h)
    blob: String,
}

/// The admin route: `POST /v1/admin/log/propose {kind, blob}`. The node checks the framing, holds the
/// proposal and gossips it to the members; the leader of the next batch includes it. The answer says only
/// that the proposal is held: the enclave's verdict comes at apply (watch the log, or the set's status).
pub fn router(tx: tokio::sync::mpsc::Sender<Local>) -> axum::Router {
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    axum::Router::new().route(
        "/v1/admin/log/propose",
        axum::routing::post(move |body: axum::body::Bytes| {
            let tx = tx.clone();
            async move {
                let bad = |m: String| {
                    (
                        StatusCode::BAD_REQUEST,
                        axum::Json(serde_json::json!({"error": m})),
                    )
                        .into_response()
                };
                let b: ProposeBody = match serde_json::from_slice(&body) {
                    Ok(b) => b,
                    Err(e) => return bad(format!("body: {e}")),
                };
                let blob = match hex::decode(&b.blob) {
                    Ok(x) => x,
                    Err(_) => return bad("blob is not hex".into()),
                };
                if let Err(e) = check_blob(b.kind, &blob) {
                    return bad(format!("{e:#}"));
                }
                let hash = hex::encode(Sha256::digest(&blob));
                let (rtx, rrx) = tokio::sync::oneshot::channel();
                if tx
                    .send(Local {
                        kind: b.kind,
                        blob,
                        reply: rtx,
                    })
                    .await
                    .is_err()
                {
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "the log loop is not running",
                    )
                        .into_response();
                }
                match rrx.await {
                    Ok(Added::New) | Ok(Added::Known) => {
                        axum::Json(serde_json::json!({"status": "held", "blob_sha256": hash}))
                            .into_response()
                    }
                    Ok(Added::Full) => {
                        (StatusCode::TOO_MANY_REQUESTS, "the proposal book is full").into_response()
                    }
                    Err(_) => (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "the log loop did not answer",
                    )
                        .into_response(),
                }
            }
        }),
    )
}

/// The operator's local drop, handed to this node's log loop by the admin route: the proposal with this
/// blob SHA-256, or every held one (`None`). The answer is (dropped, still held).
#[derive(Debug)]
pub struct DropReq {
    pub hash: Option<[u8; 32]>,
    pub reply: tokio::sync::oneshot::Sender<(usize, usize)>,
}

#[derive(serde::Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct DropBody {
    /// the SHA-256 of the blob to drop (hex, as the propose route answered); absent = every held one
    #[serde(default)]
    blob_sha256: Option<String>,
}

/// Parse the drop route's body: empty or `{}` drops every held proposal, `{"blob_sha256": "<hex>"}` one.
pub fn parse_drop_body(body: &[u8]) -> Result<Option<[u8; 32]>> {
    if body.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(None);
    }
    let b: DropBody = serde_json::from_slice(body).map_err(|e| anyhow::anyhow!("body: {e}"))?;
    match b.blob_sha256 {
        None => Ok(None),
        Some(h) => {
            let v = hex::decode(h.trim()).map_err(|_| anyhow::anyhow!("blob_sha256 is not hex"))?;
            let a: [u8; 32] = v
                .try_into()
                .map_err(|_| anyhow::anyhow!("blob_sha256 is not 32 bytes"))?;
            Ok(Some(a))
        }
    }
}

/// The admin route: `POST /v1/admin/log/proposals/drop` (body empty, `{}`, or `{"blob_sha256": "<hex>"}`).
/// Drops held proposals from THIS node's book only; nothing is gossiped (each member's book is its own
/// operator's to clear). Served on the log admin listener, beside quiesce. Answers `{dropped, held}`.
pub fn drop_router(tx: tokio::sync::mpsc::Sender<DropReq>) -> axum::Router {
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    axum::Router::new().route(
        "/v1/admin/log/proposals/drop",
        axum::routing::post(move |body: axum::body::Bytes| {
            let tx = tx.clone();
            async move {
                let hash = match parse_drop_body(&body) {
                    Ok(h) => h,
                    Err(e) => {
                        return (
                            StatusCode::BAD_REQUEST,
                            axum::Json(serde_json::json!({"error": format!("{e:#}")})),
                        )
                            .into_response()
                    }
                };
                let (rtx, rrx) = tokio::sync::oneshot::channel();
                if tx.send(DropReq { hash, reply: rtx }).await.is_err() {
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "the log loop is not running",
                    )
                        .into_response();
                }
                match rrx.await {
                    Ok((dropped, held)) => {
                        tracing::warn!(
                            dropped,
                            held,
                            one = hash.map(hex::encode),
                            "log admin: held set-change proposals dropped on this node"
                        );
                        axum::Json(serde_json::json!({"dropped": dropped, "held": held}))
                            .into_response()
                    }
                    Err(_) => (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "the log loop did not answer",
                    )
                        .into_response(),
                }
            }
        }),
    )
}

/// `log-proposals-drop`: one call to this node's log admin listener.
pub async fn cli_drop(admin: &str, blob_sha256: Option<&str>) -> Result<()> {
    let body = blob_sha256.map(|h| serde_json::json!({ "blob_sha256": h }).to_string());
    if let Some(b) = &body {
        parse_drop_body(b.as_bytes())?;
    }
    let (code, out) = crate::admin_listen::admin_call(
        admin,
        "POST",
        "/v1/admin/log/proposals/drop",
        body.as_deref(),
    )
    .await?;
    ensure!(code == 200, "the log admin listener answered {code}: {out}");
    println!("{out}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e8(count: u32, bundle: &[u8]) -> Vec<u8> {
        let mut b = vec![0xE5; 20];
        b.extend_from_slice(&2u32.to_be_bytes());
        b.extend_from_slice(&count.to_be_bytes());
        b.extend_from_slice(&7u64.to_be_bytes());
        b.extend_from_slice(&[0x6F; 32]);
        for i in 0..count {
            b.extend_from_slice(&[0x50 + i as u8; 20]);
            b.extend_from_slice(&1u32.to_be_bytes());
        }
        b.extend_from_slice(&(bundle.len() as u32).to_be_bytes());
        b.extend_from_slice(bundle);
        b.push(1); // the governance descriptor: op ADD, member, one signature
        b.extend_from_slice(&[0x77; 32]);
        b.extend_from_slice(&64u32.to_be_bytes());
        b.extend_from_slice(&[0x88; 64]);
        b
    }

    fn e9(op: u8, parts: [&[u8]; 3]) -> Vec<u8> {
        let mut b = vec![op];
        b.extend_from_slice(&[0x4D; 32]);
        b.extend_from_slice(&[0xE5; 20]);
        b.extend_from_slice(&1u64.to_be_bytes());
        b.extend_from_slice(&[0x6A; 32]);
        for p in parts {
            b.extend_from_slice(&(p.len() as u32).to_be_bytes());
            b.extend_from_slice(p);
        }
        b
    }

    #[test]
    fn the_framing_is_the_enclaves() {
        assert!(check_blob(TYPE_MEMBERSHIP_EPOCH, &e8(3, b"QUORUMOK")).is_ok());
        assert!(
            check_blob(TYPE_MEMBERSHIP_EPOCH, &e8(0, b"QUORUMOK")).is_err(),
            "zero signers"
        );
        assert!(
            check_blob(TYPE_MEMBERSHIP_EPOCH, &e8(33, b"QUORUMOK")).is_err(),
            "too many signers"
        );
        assert!(
            check_blob(TYPE_MEMBERSHIP_EPOCH, &e8(3, b"QUORUM")).is_err(),
            "bundle under 8"
        );
        let mut t = e8(3, b"QUORUMOK");
        t.push(0);
        assert!(
            check_blob(TYPE_MEMBERSHIP_EPOCH, &t).is_err(),
            "trailing byte"
        );
        t.truncate(t.len() - 2);
        assert!(
            check_blob(TYPE_MEMBERSHIP_EPOCH, &t).is_err(),
            "short descriptor"
        );
        // the governance descriptor is framed exactly
        let g = e8(3, b"QUORUMOK");
        let d = g.len() - (1 + 32 + 4 + 64);
        assert!(
            check_blob(TYPE_MEMBERSHIP_EPOCH, &g[..d]).is_err(),
            "no governance descriptor"
        );
        assert!(
            check_blob(TYPE_MEMBERSHIP_EPOCH, &g[..d + 36]).is_err(),
            "a descriptor cut in its length"
        );
        let mut x = g.clone();
        x[d + 36] = 65;
        assert!(
            check_blob(TYPE_MEMBERSHIP_EPOCH, &x).is_err(),
            "a descriptor length beyond the blob"
        );

        assert!(check_blob(TYPE_ALLOWLIST, &e9(1, [b"QUORUMOK", b"REPRO", b"D"])).is_ok());
        assert!(
            check_blob(TYPE_ALLOWLIST, &e9(2, [b"QUORUMOK", b"", b"D"])).is_ok(),
            "a remove has no repro"
        );
        assert!(
            check_blob(TYPE_ALLOWLIST, &e9(3, [b"QUORUMOK", b"", b"D"])).is_err(),
            "unknown op"
        );
        assert!(
            check_blob(TYPE_ALLOWLIST, &e9(1, [b"QUORUM", b"R", b"D"])).is_err(),
            "bundle under 8"
        );
        let mut t = e9(1, [b"QUORUMOK", b"R", b"D"]);
        t.push(0);
        assert!(check_blob(TYPE_ALLOWLIST, &t).is_err(), "trailing byte");
        let t = e9(1, [b"QUORUMOK", b"R", b"D"]);
        assert!(
            check_blob(TYPE_ALLOWLIST, &t[..ALLOW_FIXED + 2]).is_err(),
            "cut length prefix"
        );
        assert!(check_blob(4, &t).is_err(), "not a set-change type");
        assert!(
            check_blob(TYPE_ALLOWLIST, &vec![1; MAX_BLOB + 1]).is_err(),
            "too long"
        );
    }

    #[test]
    fn the_entry_is_type_len_and_blob_hash() {
        let b = e8(3, b"QUORUMOK");
        let e = entry(TYPE_MEMBERSHIP_EPOCH, &b);
        assert_eq!(e.len(), 37);
        assert_eq!(&e[..5], &[12, 0, 0, 0, 32]);
        assert_eq!(&e[5..], Sha256::digest(&b).as_slice());
    }

    #[test]
    fn e9s_lead_and_one_e8_closes_the_batch() {
        let now = Instant::now();
        let mut bk = Book::default();
        let a = e8(3, b"QUORUMOK-a");
        let b = e8(3, b"QUORUMOK-b");
        let x = e9(1, [b"QUORUMOK", b"R", b"D"]);
        assert_eq!(bk.add(TYPE_MEMBERSHIP_EPOCH, a.clone(), now), Added::New);
        assert_eq!(bk.add(TYPE_MEMBERSHIP_EPOCH, b.clone(), now), Added::New);
        assert_eq!(bk.add(TYPE_ALLOWLIST, x.clone(), now), Added::New);
        assert_eq!(
            bk.add(TYPE_ALLOWLIST, x.clone(), now),
            Added::Known,
            "a gossip echo"
        );
        let (lead, has_e8) = bk.for_batch(now);
        assert!(has_e8);
        assert_eq!(lead.len(), 2, "the E9 and ONE E8");
        assert_eq!(lead[0].1, x, "the E9 first");
        assert_eq!(lead[1].1, a, "the oldest E8, last");
        bk.settle(&a);
        bk.settle(&x);
        let (lead, has_e8) = bk.for_batch(now);
        assert!(
            has_e8 && lead.len() == 1 && lead[0].1 == b,
            "the next E8 waits for the next batch"
        );
        bk.settle(&b);
        let (lead, has_e8) = bk.for_batch(now);
        assert!(!has_e8 && lead.is_empty());
    }

    #[test]
    fn a_full_book_refuses_and_old_proposals_expire() {
        let now = Instant::now();
        let mut bk = Book::default();
        for i in 0..MAX_HELD {
            let p = e9(1, [b"QUORUMOK", &[i as u8], b"D"]);
            assert_eq!(bk.add(TYPE_ALLOWLIST, p, now), Added::New);
        }
        assert_eq!(
            bk.add(TYPE_ALLOWLIST, e9(1, [b"QUORUMOK", b"late", b"D"]), now),
            Added::Full
        );
        let later = now + TTL;
        assert_eq!(
            bk.add(TYPE_ALLOWLIST, e9(1, [b"QUORUMOK", b"late", b"D"]), later),
            Added::New
        );
        assert_eq!(bk.len(), 1, "the expired ones are gone");
    }

    /// Golden vector: the bytes the enclave's own SIM harness builds for an E9 (log-harness.py [16],
    /// `e9()`, enclave main 9ec71268), recomputed with that function verbatim over these inputs: the
    /// harness measurement, escrow 00..13, epoch 1, prev = the implicit genesis allowlist digest of that
    /// escrow, parts Q×9 / R×5 / D×64. The blob's SHA-256 and the entry are pinned.
    #[test]
    fn the_e9_blob_is_the_enclaves_layout() {
        let h32 = |s: &str| -> [u8; 32] { hex::decode(s).unwrap().try_into().unwrap() };
        let a = AllowlistOp {
            op: 1,
            mrenclave: h32("2e4c8ee53a2404f1fc1e80c471fc52ec6c01266e36896b83e6b2c70cd9445b05"),
            escrow: core::array::from_fn(|i| i as u8),
            proposed_epoch: 1,
            prev_allowlist_hash: h32(
                "a0235de011b7393dceadad976f7147ad9de70ffc7c26bcd150f4a5c74293164c",
            ),
        };
        let b = encode_allowlist(&a, &[b'Q'; 9], &[b'R'; 5], &[b'D'; 64]).unwrap();
        assert_eq!(b.len(), 183);
        assert_eq!(
            hex::encode(Sha256::digest(&b)),
            "7e695b1ea36e4db44af357724b484f55497c9b74ec8b74871bf59ae7cb98ace6"
        );
        assert_eq!(
            hex::encode(entry(TYPE_ALLOWLIST, &b)),
            "0d000000207e695b1ea36e4db44af357724b484f55497c9b74ec8b74871bf59ae7cb98ace6"
        );
        // the fields sit where the enclave's apply reads them (b[0], b+1, b+33, get_u64(b+53), b+61)
        assert_eq!(b[0], 1);
        assert_eq!(&b[1..33], &a.mrenclave);
        assert_eq!(&b[33..53], &a.escrow);
        assert_eq!(&b[53..61], &1u64.to_be_bytes());
        assert_eq!(&b[61..93], &a.prev_allowlist_hash);
        assert_eq!(&b[93..97], &9u32.to_be_bytes());
        // a remove carries an empty repro part; a quorum bundle under 8 bytes is refused before sending
        let rm = AllowlistOp { op: 2, ..a.clone() };
        assert!(encode_allowlist(&rm, &[b'Q'; 9], &[], &[b'D'; 64]).is_ok());
        assert!(encode_allowlist(&a, &[b'Q'; 7], &[b'R'; 5], &[b'D'; 64]).is_err());
        let bad = AllowlistOp { op: 3, ..a };
        assert!(encode_allowlist(&bad, &[b'Q'; 9], &[], &[b'D'; 64]).is_err());
    }

    #[test]
    fn live_counts_only_unexpired_proposals() {
        let now = Instant::now();
        let mut bk = Book::default();
        bk.add(TYPE_ALLOWLIST, e9(1, [b"QUORUMOK", b"R", b"D"]), now);
        assert_eq!(bk.live(now), 1);
        assert_eq!(bk.live(now + TTL), 0);
    }

    #[test]
    fn a_member_drops_its_copy_once_an_applied_batch_carries_it() {
        let now = Instant::now();
        let mut bk = Book::default();
        let x = e9(1, [b"QUORUMOK", b"R", b"D"]);
        let y = e9(1, [b"QUORUMOK", b"R2", b"D"]);
        bk.add(TYPE_ALLOWLIST, x.clone(), now);
        bk.add(TYPE_ALLOWLIST, y.clone(), now);
        let other = vec![0xAB; 40];
        let framed = crate::log_entry::frame_side_blobs(&[other, x]).unwrap();
        assert_eq!(bk.settle_carried(&framed), 1);
        let (lead, _) = bk.for_batch(now);
        assert_eq!(lead.len(), 1);
        assert_eq!(lead[0].1, y, "only the carried one left");
        assert_eq!(
            bk.settle_carried(&[0, 0, 0]),
            0,
            "an unreadable section drops nothing"
        );
    }

    /// F2: a held proposal no batch carried leaves every member's book once the certified log moved
    /// SEQ_TTL batches past the anchor, and not before. Nothing moves without a certified seq.
    #[test]
    fn an_uncarried_proposal_leaves_by_the_certified_log_not_by_one_nodes_word() {
        let now = Instant::now();
        let x = e9(1, [b"QUORUMOK", b"R", b"D"]);
        let hx: [u8; 32] = Sha256::digest(&x).into();
        // two members that took the gossip at different certified seqs (one batch apart)
        let mut a = Book::default();
        let mut b = Book::default();
        a.add(TYPE_ALLOWLIST, x.clone(), now);
        b.add(TYPE_ALLOWLIST, x.clone(), now);
        assert!(
            a.expire_by_log(None).is_empty(),
            "no certified seq: nothing moves"
        );
        assert!(a.expire_by_log(Some(40)).is_empty(), "anchored at 40");
        assert!(b.expire_by_log(Some(41)).is_empty(), "anchored at 41");
        for fin in 41..40 + SEQ_TTL {
            assert!(
                a.expire_by_log(Some(fin)).is_empty(),
                "a still holds at {fin}"
            );
        }
        assert_eq!(
            a.expire_by_log(Some(40 + SEQ_TTL)),
            vec![(TYPE_ALLOWLIST, hx)]
        );
        assert_eq!(a.len(), 0);
        assert!(
            b.expire_by_log(Some(40 + SEQ_TTL)).is_empty(),
            "b anchored one later"
        );
        assert_eq!(
            b.expire_by_log(Some(41 + SEQ_TTL)),
            vec![(TYPE_ALLOWLIST, hx)]
        );
        // a quiesced cluster (no certified progress) keeps it until the wall-clock TTL
        let mut c = Book::default();
        c.add(TYPE_ALLOWLIST, x, now);
        for _ in 0..100 {
            assert!(c.expire_by_log(Some(7)).is_empty());
        }
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn the_operator_drop_is_local_and_exact() {
        let now = Instant::now();
        let mut bk = Book::default();
        let x = e9(1, [b"QUORUMOK", b"R", b"D"]);
        let y = e9(1, [b"QUORUMOK", b"R2", b"D"]);
        bk.add(TYPE_ALLOWLIST, x.clone(), now);
        bk.add(TYPE_ALLOWLIST, y, now);
        let hx: [u8; 32] = Sha256::digest(&x).into();
        assert_eq!(
            bk.drop_local(Some(&[0; 32])),
            0,
            "an unknown hash drops nothing"
        );
        assert_eq!(bk.drop_local(Some(&hx)), 1);
        assert_eq!(bk.held().len(), 1);
        assert_eq!(bk.drop_local(None), 1);
        assert_eq!(bk.len(), 0);
    }

    #[test]
    fn the_drop_body() {
        assert_eq!(parse_drop_body(b"").unwrap(), None);
        assert_eq!(parse_drop_body(b"{}").unwrap(), None);
        let h = "ab".repeat(32);
        let b = format!(r#"{{"blob_sha256":"{h}"}}"#);
        assert_eq!(parse_drop_body(b.as_bytes()).unwrap(), Some([0xab; 32]));
        assert!(parse_drop_body(br#"{"blob_sha256":"zz"}"#).is_err());
        assert!(parse_drop_body(br#"{"blob_sha256":"abab"}"#).is_err());
        assert!(parse_drop_body(br#"{"x":1}"#).is_err());
    }

    /// The drop route is served on the admin listener (here its unix socket) and reaches only the
    /// book of the loop it is wired to.
    #[tokio::test]
    async fn the_drop_route_clears_this_nodes_book_through_the_admin_socket() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock = dir.path().join("log.sock");
        let (tx, mut rx) = tokio::sync::mpsc::channel::<DropReq>(4);
        let x = e9(1, [b"QUORUMOK", b"R", b"D"]);
        let hx = hex::encode(Sha256::digest(&x));
        tokio::spawn(async move {
            let mut bk = Book::default();
            bk.add(TYPE_ALLOWLIST, x, Instant::now());
            bk.add(
                TYPE_ALLOWLIST,
                e9(1, [b"QUORUMOK", b"R2", b"D"]),
                Instant::now(),
            );
            while let Some(d) = rx.recv().await {
                let n = bk.drop_local(d.hash.as_ref());
                let _ = d.reply.send((n, bk.len()));
            }
        });
        let (s2, app) = (sock.clone(), drop_router(tx));
        tokio::spawn(async move {
            let _ = crate::admin_listen::serve_admin(
                "log-propose-listen",
                s2.to_str().unwrap(),
                app,
                "log",
            )
            .await;
        });
        for _ in 0..200 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let s = sock.to_str().unwrap();
        let one = format!(r#"{{"blob_sha256":"{hx}"}}"#);
        let (c, b) =
            crate::admin_listen::admin_call(s, "POST", "/v1/admin/log/proposals/drop", Some(&one))
                .await
                .unwrap();
        assert_eq!(c, 200, "{b}");
        assert!(
            b.contains("\"dropped\":1") && b.contains("\"held\":1"),
            "{b}"
        );
        let (c, _) = crate::admin_listen::admin_call(
            s,
            "POST",
            "/v1/admin/log/proposals/drop",
            Some("{\"x\":1}"),
        )
        .await
        .unwrap();
        assert_eq!(c, 400);
        let (c, b) =
            crate::admin_listen::admin_call(s, "POST", "/v1/admin/log/proposals/drop", None)
                .await
                .unwrap();
        assert_eq!(c, 200, "{b}");
        assert!(
            b.contains("\"dropped\":1") && b.contains("\"held\":0"),
            "{b}"
        );
    }
}
