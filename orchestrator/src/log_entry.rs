//! #225 10d-1: the canonical encoding of the trading entries the leader adds to the replicated log.
//!
//! Byte-for-byte the enclave's `perp_log_encode_entry` (perp_log.cpp): a 5-byte header
//! (type u8, body length u32), then the body, every integer big-endian. Since #227 a PLACE and a
//! CANCEL carry the owner's authority INLINE: pubkey 33 | sig_len u8 | sig, zero-padded to 72 |
//! nonce u64 (| expiry u64 on a PLACE). An EVICT (#239) carries no signature. The enclave rebuilds the signed message from these fields and
//! verifies it; this module only frames what the client signed, it never signs. The vectors in the
//! tests were produced by the enclave's own encoder, not derived from this file.

// Wired by the 10d-1 producer loop, which waits for the auditor's 10d-1 ruling; until then only the
// tests use it.
#![allow(dead_code)]

use anyhow::{ensure, Result};

pub const ENTRY_HDR_LEN: usize = 5;
pub const USER_ID_SIZE: usize = 36;
pub const AUTH_SIG_LEN: usize = 72;
pub const AUTH_LEN: usize = 33 + 1 + AUTH_SIG_LEN + 8;
pub const PLACE_LEN: usize = 76 + AUTH_LEN + 8;
pub const CANCEL_LEN: usize = 44 + AUTH_LEN;
pub const FILL_LEN: usize = 32;
pub const EVICT_LEN: usize = 8;
/// E1: the entry names its side blob by SHA-256.
pub const MANIFESTS_LEN: usize = 32;
/// E1: at most this many manifests per blob (`XRPL_ANCHORED_MASTER_COUNT`).
pub const MAX_MANIFESTS: usize = 6;
/// E2: epoch u64 | prev_hash 32 | pinned u64 | num u32 | den u32 | blob_hash 32 (perp_log.h:47).
pub const UNL_POLICY_LEN: usize = 88;
/// E3: probe_tx_hash 32 | blob_hash 32 (perp_log.h:48).
pub const BINDING_LEN: usize = 64;
/// E4: blob_hash 32, the SPV proof (perp_log.h:49).
pub const DEPOSIT_LEN: usize = 32;
/// E5: blob_hash 32, the user's authorised Payment (perp_log.h:55).
pub const WD_RESERVE_LEN: usize = 32;
/// E6: kind u8 | blob_hash 32, the SPV proof (perp_log.h:56).
pub const WD_SETTLE_LEN: usize = 33;
/// E5's side blob: the Payment is 1..=1024 bytes (PERP_LOG_WD_TX_MAX, perp_log.h:205), the user's
/// signature 1..=72 (WAUTH_SIG_MAX, withdraw_auth.h:28; perp_log.cpp:427).
pub const WD_TX_MAX: usize = 1024;
pub const WD_SIG_MAX: usize = 72;
/// E3's side blob: the binder's signature is 8..=72 bytes (perp_log.cpp parse_binding_blob,
/// BAUTH_SIG_MIN..WAUTH_SIG_MAX).
pub const BIND_SIG_MIN: usize = crate::bind_auth::SIG_MIN;
pub const BIND_SIG_MAX: usize = crate::bind_auth::SIG_MAX;

pub const TYPE_PLACE: u8 = 1;
pub const TYPE_CANCEL: u8 = 2;
pub const TYPE_FILL: u8 = 3;
pub const TYPE_EVICT: u8 = 11;
pub const TYPE_MANIFESTS: u8 = 4;
pub const TYPE_UNL_POLICY: u8 = 5;
pub const TYPE_DEPOSIT_BINDING: u8 = 6;
pub const TYPE_DEPOSIT: u8 = 7;
/// A deposit in a ledger whose validations were not kept; the proof is XHWF (a recent
/// anchor + the ancestor chain). Same 32-byte body as E4.
pub const TYPE_DEPOSIT_HISTORICAL: u8 = 14;
pub const TYPE_WITHDRAW_RESERVE: u8 = 8;
pub const TYPE_WITHDRAW_SETTLE: u8 = 9;

/// E6 kinds (`PERP_WD_*`, perp_withdraw_spv.h); anything else is not an encoding
/// (`wd_kind_ok`, perp_log.cpp:30).
pub const WD_FINALIZE: u8 = 1;
pub const WD_FINALIZE_HISTORICAL: u8 = 2;
pub const WD_ROLLBACK_STOLEN: u8 = 3;
pub const WD_ROLLBACK_EXPIRED: u8 = 4;
/// R-f: the row's own Payment was included at S but failed (a tec result): nothing was delivered,
/// so the row's XRP goes back to the user. Same proof bytes as a finalize (XDEP).
pub const WD_ROLLBACK_FAILED: u8 = 5;
/// R-f proven the way kind 2 proves a finalize: a quorum over a recent anchor ledger, the skip hop
/// and parent links down to the ledger holding the failed Payment (XHWF). The enclave runs kind 5's
/// gates on it; the ledger it proves (its R-c watermark) is the ANCHOR, as for kind 2.
pub const WD_ROLLBACK_FAILED_HISTORICAL: u8 = 6;

/// The owner's authority over one order, as the client produced it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderAuth {
    pub pubkey: [u8; 33],
    pub sig: Vec<u8>,
    pub nonce: u64,
}

/// A new order. `order_id` is leader-assigned; every other field is what the owner signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    pub order_id: u64,
    pub user_id: String,
    pub side: u8,
    pub kind: u8,
    pub tif: u8,
    pub reduce_only: u8,
    pub target_position_id: u32,
    pub limit: i64,
    pub size: i64,
    pub leverage: i64,
    pub auth: OrderAuth,
    pub expiry: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cancel {
    pub order_id: u64,
    pub user_id: String,
    /// `auth.nonce` names the TARGET order by the nonce its owner signed it with.
    pub auth: OrderAuth,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fill {
    pub taker_order_id: u64,
    pub maker_order_id: u64,
    pub size: i64,
    pub price: i64,
}

/// The enclave's canonical user id: non-empty ASCII, NUL-padded to 36 with no byte after the NUL.
fn put_uid(out: &mut Vec<u8>, u: &str) -> Result<()> {
    let b = u.as_bytes();
    ensure!(
        !b.is_empty() && b.len() < USER_ID_SIZE,
        "user id must be 1..=35 bytes"
    );
    ensure!(!b.contains(&0), "user id must not contain NUL");
    out.extend_from_slice(b);
    out.resize(out.len() + (USER_ID_SIZE - b.len()), 0);
    Ok(())
}

/// The enclave's auth_canonical: sig_len 1..=72, exactly 64 under an ed25519 (0xED) key.
fn put_auth(out: &mut Vec<u8>, a: &OrderAuth, expiry: Option<u64>) -> Result<()> {
    let n = a.sig.len();
    ensure!(
        (1..=AUTH_SIG_LEN).contains(&n),
        "signature length {n} not in 1..=72"
    );
    ensure!(
        a.pubkey[0] != 0xED || n == 64,
        "an ed25519 signature is exactly 64 bytes"
    );
    out.extend_from_slice(&a.pubkey);
    out.push(n as u8); // n <= 72, checked above
    out.extend_from_slice(&a.sig);
    out.resize(out.len() + (AUTH_SIG_LEN - n), 0);
    out.extend_from_slice(&a.nonce.to_be_bytes());
    if let Some(x) = expiry {
        out.extend_from_slice(&x.to_be_bytes());
    }
    Ok(())
}

fn header(t: u8, len: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(ENTRY_HDR_LEN + len);
    v.push(t);
    // every body length is a small constant above, so it always fits a u32
    v.extend_from_slice(&(len as u32).to_be_bytes());
    v
}

pub fn encode_place(p: &Place) -> Result<Vec<u8>> {
    let mut v = header(TYPE_PLACE, PLACE_LEN);
    v.extend_from_slice(&p.order_id.to_be_bytes());
    put_uid(&mut v, &p.user_id)?;
    v.extend_from_slice(&[p.side, p.kind, p.tif, p.reduce_only]);
    v.extend_from_slice(&p.target_position_id.to_be_bytes());
    v.extend_from_slice(&p.limit.to_be_bytes());
    v.extend_from_slice(&p.size.to_be_bytes());
    v.extend_from_slice(&p.leverage.to_be_bytes());
    put_auth(&mut v, &p.auth, Some(p.expiry))?;
    debug_assert_eq!(v.len(), ENTRY_HDR_LEN + PLACE_LEN);
    Ok(v)
}

pub fn encode_cancel(c: &Cancel) -> Result<Vec<u8>> {
    let mut v = header(TYPE_CANCEL, CANCEL_LEN);
    v.extend_from_slice(&c.order_id.to_be_bytes());
    put_uid(&mut v, &c.user_id)?;
    put_auth(&mut v, &c.auth, None)?;
    debug_assert_eq!(v.len(), ENTRY_HDR_LEN + CANCEL_LEN);
    Ok(v)
}

pub fn encode_fill(f: &Fill) -> Vec<u8> {
    let mut v = header(TYPE_FILL, FILL_LEN);
    v.extend_from_slice(&f.taker_order_id.to_be_bytes());
    v.extend_from_slice(&f.maker_order_id.to_be_bytes());
    v.extend_from_slice(&f.size.to_be_bytes());
    v.extend_from_slice(&f.price.to_be_bytes());
    v
}

/// #239: the leader removes the taker's first crossing maker when it cannot pay (-147). No signature:
/// the leader holds no user's key, and the enclave itself decides whether the eviction is required.
/// E1's side blob: `[u16 BE len | manifest]{1..MAX_MANIFESTS}`, nothing after.
pub fn manifests_blob(manifests: &[Vec<u8>]) -> Result<Vec<u8>> {
    ensure!(
        (1..=MAX_MANIFESTS).contains(&manifests.len()),
        "E1 carries 1..={MAX_MANIFESTS} manifests, not {}",
        manifests.len()
    );
    let mut v = Vec::new();
    for m in manifests {
        let n = u16::try_from(m.len()).ok().filter(|n| *n > 0);
        let Some(n) = n else {
            anyhow::bail!("a manifest is empty or longer than 65535 bytes");
        };
        v.extend_from_slice(&n.to_be_bytes());
        v.extend_from_slice(m);
    }
    Ok(v)
}

/// E1: the MANIFESTS entry for `blob` (it names the blob by its SHA-256).
pub fn encode_manifests(blob: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    let mut v = header(TYPE_MANIFESTS, MANIFESTS_LEN);
    v.extend_from_slice(&sha2::Sha256::digest(blob));
    v
}

/// A record's side blobs: `[u32 BE len | bytes]*`, no empty blob (`perp_log_split_blobs`).
pub fn frame_side_blobs(blobs: &[Vec<u8>]) -> Result<Vec<u8>> {
    let mut v = Vec::new();
    for b in blobs {
        let n = u32::try_from(b.len()).ok().filter(|n| *n > 0);
        let Some(n) = n else {
            anyhow::bail!("a side blob is empty or too long");
        };
        v.extend_from_slice(&n.to_be_bytes());
        v.extend_from_slice(b);
    }
    Ok(v)
}

/// The inverse of [`frame_side_blobs`]: the blobs of a record's side-blob section (u32 BE length, then
/// the bytes, repeated; an empty blob or a length past the end is an error, as in the enclave's
/// perp_log_split_blobs).
pub fn split_side_blobs(mut p: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    while !p.is_empty() {
        anyhow::ensure!(p.len() >= 4, "a side blob length is cut");
        let n = u32::from_be_bytes([p[0], p[1], p[2], p[3]]) as usize;
        p = &p[4..];
        anyhow::ensure!(
            n > 0 && p.len() >= n,
            "a side blob is empty or runs past the end"
        );
        out.push(p[..n].to_vec());
        p = &p[n..];
    }
    Ok(out)
}

/// E2: the policy step an UNL_POLICY entry proposes (`PerpLogUnlPolicy`, perp_log_trust.h).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlPolicy {
    pub epoch: u64,
    pub prev_hash: [u8; 32],
    pub pinned_ledger_seq: u64,
    pub quorum_num: u32,
    pub quorum_den: u32,
}

/// E2: the UNL_POLICY entry for `p`, naming its auth blob (`unl_e2::frame_auth`) by SHA-256.
pub fn encode_unl_policy(p: &UnlPolicy, blob: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    let mut v = header(TYPE_UNL_POLICY, UNL_POLICY_LEN);
    v.extend_from_slice(&p.epoch.to_be_bytes());
    v.extend_from_slice(&p.prev_hash);
    v.extend_from_slice(&p.pinned_ledger_seq.to_be_bytes());
    v.extend_from_slice(&p.quorum_num.to_be_bytes());
    v.extend_from_slice(&p.quorum_den.to_be_bytes());
    v.extend_from_slice(&sha2::Sha256::digest(blob));
    v
}

/// The entry type a deposit proof travels in: an XHWF (historical) proof is type 14, anything else
/// (XDEP) is E4. The enclave checks the transport against the type, so a wrong pairing only refuses.
pub fn deposit_type_for(proof: &[u8]) -> u8 {
    if proof.starts_with(b"XHWF") {
        TYPE_DEPOSIT_HISTORICAL
    } else {
        TYPE_DEPOSIT
    }
}

/// E4 (or its historical twin, by the proof's magic): the DEPOSIT entry for an SPV proof.
pub fn encode_deposit(proof: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    let mut v = header(deposit_type_for(proof), DEPOSIT_LEN);
    v.extend_from_slice(&sha2::Sha256::digest(proof));
    v
}

/// E3: the binder's PERP_BIND_AUTH_v1 authorisation, as the enclave reads it. The probe's tx hash
/// rides in the entry; the escrow and the time are the enclave's own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub probe_tx_hash: [u8; 32],
    pub user_id: String,
    pub pubkey: [u8; 33],
    pub sig: Vec<u8>,
    pub sender_account_id: [u8; 20],
    pub dest_tag: u32,
    pub expiry: u64,
}

/// E3's side blob: `[user_id 36 | pubkey 33 | u8 sig_len (8..=72) | sig | sender AccountID 20 |
/// dest_tag u32 BE | expiry u64 BE]`, nothing after (perp_log.h, PERP_LOG_BIND_DATA_LEN /
/// PERP_LOG_BIND_TAIL_LEN).
pub fn binding_blob(b: &Binding) -> Result<Vec<u8>> {
    let n = b.sig.len();
    ensure!(
        (BIND_SIG_MIN..=BIND_SIG_MAX).contains(&n),
        "binding signature length {n} not in {BIND_SIG_MIN}..={BIND_SIG_MAX}"
    );
    ensure!(
        b.pubkey[0] != 0xED || n == 64,
        "an ed25519 signature is exactly 64 bytes"
    );
    let mut v = Vec::with_capacity(USER_ID_SIZE + 33 + 1 + n + 20 + 4 + 8);
    put_uid(&mut v, &b.user_id)?;
    v.extend_from_slice(&b.pubkey);
    v.push(n as u8); // n <= 72, checked above
    v.extend_from_slice(&b.sig);
    v.extend_from_slice(&b.sender_account_id);
    v.extend_from_slice(&b.dest_tag.to_be_bytes());
    v.extend_from_slice(&b.expiry.to_be_bytes());
    Ok(v)
}

/// E3: the DEPOSIT_BINDING entry for `blob` (the probe's tx hash rides in the entry).
pub fn encode_binding(probe_tx_hash: &[u8; 32], blob: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    let mut v = header(TYPE_DEPOSIT_BINDING, BINDING_LEN);
    v.extend_from_slice(probe_tx_hash);
    v.extend_from_slice(&sha2::Sha256::digest(blob));
    v
}

/// E5: the user's authorised Payment, as the enclave reads it (`parse_wd_reserve_blob`,
/// perp_log.cpp:419-439). `tx` is the Payment's for-signing serialisation (no signature fields), the
/// same bytes the sign-only ecalls later sign: the enclave signs only a Payment whose single-sign hash
/// is the committed row's (perp_withdraw.cpp:59-62).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WithdrawReserve {
    pub tx: Vec<u8>,
    pub user_id: String,
    pub pubkey: [u8; 33],
    pub sig: Vec<u8>,
    pub nonce: u64,
    pub max_ledger: u32,
}

/// E5's side blob: `[u16 BE tx_len | tx | user_id 36 | pubkey 33 | u8 sig_len | sig | u64 BE nonce |
/// u32 BE max_ledger]`, nothing after (perp_log.h:192-207).
pub fn wd_reserve_blob(w: &WithdrawReserve) -> Result<Vec<u8>> {
    let tl = w.tx.len();
    ensure!(
        (1..=WD_TX_MAX).contains(&tl),
        "Payment length {tl} not in 1..={WD_TX_MAX}"
    );
    let n = w.sig.len();
    ensure!(
        (1..=WD_SIG_MAX).contains(&n),
        "withdrawal signature length {n} not in 1..={WD_SIG_MAX}"
    );
    let mut v = Vec::with_capacity(2 + tl + USER_ID_SIZE + 33 + 1 + n + 12);
    v.extend_from_slice(&(tl as u16).to_be_bytes()); // tl <= 1024, checked above
    v.extend_from_slice(&w.tx);
    put_uid(&mut v, &w.user_id)?;
    v.extend_from_slice(&w.pubkey);
    v.push(n as u8); // n <= 72, checked above
    v.extend_from_slice(&w.sig);
    v.extend_from_slice(&w.nonce.to_be_bytes());
    v.extend_from_slice(&w.max_ledger.to_be_bytes());
    Ok(v)
}

/// E5: the WITHDRAW_RESERVE entry for `blob` (it names the blob by its SHA-256).
pub fn encode_wd_reserve(blob: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    let mut v = header(TYPE_WITHDRAW_RESERVE, WD_RESERVE_LEN);
    v.extend_from_slice(&sha2::Sha256::digest(blob));
    v
}

/// E6: the WITHDRAW_SETTLE entry of `kind` for the SPV proof `proof` (the same bytes the legacy
/// finalize / rollback ecalls take: perp_withdraw_settle_sealed, Enclave.cpp:7343).
pub fn encode_wd_settle(kind: u8, proof: &[u8]) -> Result<Vec<u8>> {
    use sha2::Digest;
    ensure!(
        (WD_FINALIZE..=WD_ROLLBACK_FAILED_HISTORICAL).contains(&kind),
        "withdrawal settle kind {kind} not in 1..=6"
    );
    let mut v = header(TYPE_WITHDRAW_SETTLE, WD_SETTLE_LEN);
    v.push(kind);
    v.extend_from_slice(&sha2::Sha256::digest(proof));
    Ok(v)
}

pub fn encode_evict(order_id: u64) -> Vec<u8> {
    let mut v = header(TYPE_EVICT, EVICT_LEN);
    v.extend_from_slice(&order_id.to_be_bytes());
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    // Produced by the enclave's perp_log_encode_entry at 161c787e (scratch generator, same fields).
    const PLACE_VEC: &str = "01000000C6010203040506070872505431536A7132594772424D5474745834475A486A4B75396479667A62704159650000010102010A0B0C0D00000000075BCD15FFFFFFFFFFFFFFFB000000000000000702030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20212247A0A1A2A3A4A5A6A7A8A9AAABACADAEAFB0B1B2B3B4B5B6B7B8B9BABBBCBDBEBFC0C1C2C3C4C5C6C7C8C9CACBCCCDCECFD0D1D2D3D4D5D6D7D8D9DADBDCDDDEDFE0E1E2E3E4E5E6001122334455667788000000006924811E";
    const CANCEL_VEC: &str = "020000009E000000000000002A72505431536A7132594772424D5474745834475A486A4B75396479667A62704159650000ED0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F2040101112131415161718191A1B1C1D1E1F202122232425262728292A2B2C2D2E2F303132333435363738393A3B3C3D3E3F404142434445464748494A4B4C4D4E4F00000000000000000000000000000009";
    const EVICT_VEC: &str = "0B000000088877665544332211";
    const FILL_VEC: &str =
        "03000000200000000000000005000000000000000300000000000003E8FFFFFFFFFFFFFFFF";
    const UID: &str = "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe";

    fn place() -> Place {
        let mut pk = [0u8; 33];
        for (i, b) in pk.iter_mut().enumerate() {
            *b = 0x02 + i as u8;
        }
        Place {
            order_id: 0x0102030405060708,
            user_id: UID.into(),
            side: 1,
            kind: 1,
            tif: 2,
            reduce_only: 1,
            target_position_id: 0x0A0B0C0D,
            limit: 123456789,
            size: -5,
            leverage: 7,
            auth: OrderAuth {
                pubkey: pk,
                sig: (0..71u8).map(|i| 0xA0u8.wrapping_add(i)).collect(),
                nonce: 0x1122334455667788,
            },
            expiry: 1764000030,
        }
    }

    fn cancel() -> Cancel {
        let mut pk = [0u8; 33];
        pk[0] = 0xED;
        for (i, b) in pk.iter_mut().enumerate().skip(1) {
            *b = i as u8;
        }
        Cancel {
            order_id: 42,
            user_id: UID.into(),
            auth: OrderAuth {
                pubkey: pk,
                sig: (0..64u8).map(|i| 0x10 + i).collect(),
                nonce: 9,
            },
        }
    }

    #[test]
    fn place_matches_the_enclave_encoder() {
        assert_eq!(
            hex::encode_upper(encode_place(&place()).unwrap()),
            PLACE_VEC
        );
        assert_eq!(PLACE_VEC.len() / 2, ENTRY_HDR_LEN + 198);
    }

    #[test]
    fn cancel_matches_the_enclave_encoder() {
        assert_eq!(
            hex::encode_upper(encode_cancel(&cancel()).unwrap()),
            CANCEL_VEC
        );
        assert_eq!(CANCEL_VEC.len() / 2, ENTRY_HDR_LEN + 158);
    }

    #[test]
    fn fill_matches_the_enclave_encoder() {
        let f = Fill {
            taker_order_id: 5,
            maker_order_id: 3,
            size: 1000,
            price: -1,
        };
        assert_eq!(hex::encode_upper(encode_fill(&f)), FILL_VEC);
    }

    #[test]
    fn evict_matches_the_enclave_encoder() {
        assert_eq!(
            hex::encode_upper(encode_evict(0x8877665544332211)),
            EVICT_VEC
        );
    }

    // SHA-256("abc") (FIPS 180-2, appendix B.1): the blob hash the vectors below carry.
    const SHA_ABC: &str = "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD";

    /// E2, laid out by hand from the enclave's encoder, NOT from `encode_unl_policy`:
    /// perp_log.cpp:84 header (type u8 | len u32, put_u32 BE: perp_log.cpp:14), then perp_log.cpp:109-113
    /// put_u64(epoch) @0, prev @8, put_u64(pinned) @40, put_u32(num) @48, put_u32(den) @52, blob_hash @56;
    /// put_u64 is big-endian (perp_log.cpp:13). Length 88: perp_log.h:47.
    #[test]
    fn unl_policy_matches_the_enclave_layout() {
        let expected = [
            "05",
            "00000058",         // PERP_LOG_UNL_POLICY 5, length 88
            "0102030405060708", // epoch
            "A0A1A2A3A4A5A6A7A8A9AAABACADAEAFB0B1B2B3B4B5B6B7B8B9BABBBCBDBEBF", // prev_hash
            "0000000001596A73", // pinned_ledger_seq 22637171
            "00000005",
            "00000006", // quorum 5/6
            SHA_ABC,    // blob_hash
        ]
        .concat();
        let p = UnlPolicy {
            epoch: 0x0102030405060708,
            prev_hash: core::array::from_fn(|i| 0xA0 + i as u8),
            pinned_ledger_seq: 22_637_171,
            quorum_num: 5,
            quorum_den: 6,
        };
        assert_eq!(hex::encode_upper(encode_unl_policy(&p, b"abc")), expected);
        assert_eq!(expected.len() / 2, ENTRY_HDR_LEN + 88);
    }

    /// E4: perp_log.cpp:118-119 memcpy(blob_hash) @0; length 32: perp_log.h:49.
    #[test]
    fn deposit_matches_the_enclave_layout() {
        let expected = ["07", "00000020", SHA_ABC].concat();
        assert_eq!(hex::encode_upper(encode_deposit(b"abc")), expected);
    }

    /// E3: perp_log.cpp:115-116 probe_tx_hash @0, blob_hash @32; length 64: perp_log.h:48.
    #[test]
    fn binding_entry_matches_the_enclave_layout() {
        let probe: [u8; 32] = core::array::from_fn(|i| i as u8);
        let expected = [
            "06",
            "00000040",
            "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
            SHA_ABC,
        ]
        .concat();
        assert_eq!(hex::encode_upper(encode_binding(&probe, b"abc")), expected);
    }

    /// E3's blob, by hand from perp_log.h (the E3 comment) and parse_binding_blob (perp_log.cpp):
    /// user_id @0 (36); pubkey @36 (33); sl = blob[69]; sig @70 (sl); sender @70+sl (20);
    /// dest_tag get_u32 (BE) @90+sl; expiry get_u64 (BE) @94+sl; total 70 + sl + 32.
    #[test]
    fn binding_blob_matches_the_enclave_parser() {
        let b = Binding {
            probe_tx_hash: [0; 32],
            user_id: "rU".into(),
            pubkey: [0x02; 33],
            sig: vec![0x11; 70],
            sender_account_id: [0x22; 20],
            dest_tag: 0x0A0B0C0D,
            expiry: 0x0102030405060708,
        };
        let mut expected = format!("7255{}", "00".repeat(34));
        expected += &"02".repeat(33);
        expected += "46";
        expected += &"11".repeat(70);
        expected += &"22".repeat(20);
        expected += "0A0B0C0D";
        expected += "0102030405060708";
        let got = binding_blob(&b).unwrap();
        assert_eq!(hex::encode_upper(&got), expected);
        assert_eq!(got.len(), 36 + 33 + 1 + 70 + 20 + 4 + 8);
    }

    /// E5: perp_log.cpp:84 header (type 8: perp_log.h:76; length 32: perp_log.h:55), then
    /// perp_log.cpp:121-122 memcpy(blob_hash) @0.
    #[test]
    fn wd_reserve_entry_matches_the_enclave_layout() {
        let expected = ["08", "00000020", SHA_ABC].concat();
        assert_eq!(hex::encode_upper(encode_wd_reserve(b"abc")), expected);
    }

    /// E6: perp_log.cpp:84 header (type 9: perp_log.h:77; length 33: perp_log.h:56), then
    /// perp_log.cpp:124-126 p[0] = kind, blob_hash @1.
    #[test]
    fn wd_settle_entry_matches_the_enclave_layout() {
        for (kind, k) in [
            (1u8, "01"),
            (2, "02"),
            (3, "03"),
            (4, "04"),
            (5, "05"),
            (6, "06"),
        ] {
            let expected = ["09", "00000021", k, SHA_ABC].concat();
            assert_eq!(
                hex::encode_upper(encode_wd_settle(kind, b"abc").unwrap()),
                expected
            );
        }
        // wd_kind_ok (perp_log.cpp): the encoder returns 0 for any other kind; 7 is the first unknown
        assert!(encode_wd_settle(0, b"abc").is_err());
        assert!(encode_wd_settle(7, b"abc").is_err());
    }

    /// E5's blob, by hand from perp_log.h:192-207 and parse_wd_reserve_blob (perp_log.cpp:419-439):
    /// tl = u16 BE @0; tx @2 (tl); q = 2 + tl: user_id @q (36), pubkey @q+36 (33), sl = q[69],
    /// sig @q+70 (sl), nonce get_u64 (BE) @q+70+sl, max_ledger get_u32 (BE) @q+78+sl; total
    /// 2 + tl + 70 + sl + 12 (perp_log.cpp:428).
    #[test]
    fn wd_reserve_blob_matches_the_enclave_parser() {
        let w = WithdrawReserve {
            tx: vec![0x12, 0x00, 0x00],
            user_id: "rU".into(),
            pubkey: [0x03; 33],
            sig: vec![0x30; 71],
            nonce: 0x0102030405060708,
            max_ledger: 0x0A0B0C0D,
        };
        let mut expected = String::from("0003120000");
        expected += &format!("7255{}", "00".repeat(34));
        expected += &"03".repeat(33);
        expected += "47";
        expected += &"30".repeat(71);
        expected += "0102030405060708";
        expected += "0A0B0C0D";
        let got = wd_reserve_blob(&w).unwrap();
        assert_eq!(hex::encode_upper(&got), expected);
        assert_eq!(got.len(), 2 + 3 + 36 + 33 + 1 + 71 + 8 + 4);
    }

    #[test]
    fn a_reserve_the_enclave_would_refuse_is_not_framed() {
        let ok = WithdrawReserve {
            tx: vec![1; WD_TX_MAX],
            user_id: "rU".into(),
            pubkey: [0x02; 33],
            sig: vec![0x30; 72],
            nonce: 1,
            max_ledger: 1,
        };
        assert!(wd_reserve_blob(&ok).is_ok(), "1024 / 72 are the longest");
        let mut w = ok.clone();
        w.tx.push(1);
        assert!(wd_reserve_blob(&w).is_err(), "Payment over 1024");
        w.tx.clear();
        assert!(wd_reserve_blob(&w).is_err(), "empty Payment");
        let mut w = ok.clone();
        w.sig.push(1);
        assert!(wd_reserve_blob(&w).is_err(), "signature over 72");
        w.sig.clear();
        assert!(wd_reserve_blob(&w).is_err(), "empty signature");
        let mut w = ok;
        w.user_id = "r".repeat(36);
        assert!(wd_reserve_blob(&w).is_err(), "user id with no NUL");
    }

    #[test]
    fn a_binding_the_enclave_would_refuse_is_not_framed() {
        let ok = Binding {
            probe_tx_hash: [0; 32],
            user_id: "rU".into(),
            pubkey: [0x02; 33],
            sig: vec![0x30; 72],
            sender_account_id: [0x22; 20],
            dest_tag: 1,
            expiry: 1,
        };
        assert!(binding_blob(&ok).is_ok(), "72 is the longest signature");
        let mut b = ok.clone();
        b.sig = vec![0x30; 8];
        assert!(binding_blob(&b).is_ok(), "8 is the shortest signature");
        b.sig = vec![0x30; 73];
        assert!(binding_blob(&b).is_err(), "signature over 72");
        b.sig = vec![0x30; 7];
        assert!(binding_blob(&b).is_err(), "signature under 8");
        b.sig.clear();
        assert!(binding_blob(&b).is_err(), "empty signature");
        let mut b = ok.clone();
        b.pubkey[0] = 0xED;
        assert!(binding_blob(&b).is_err(), "ed25519 signature must be 64");
        b.sig = vec![0x11; 64];
        assert!(binding_blob(&b).is_ok(), "ed25519 with 64");
        let mut b = ok.clone();
        b.user_id = "r".repeat(36);
        assert!(binding_blob(&b).is_err(), "user id with no NUL");
        let mut b = ok;
        b.user_id = String::new();
        assert!(binding_blob(&b).is_err(), "empty user id");
    }

    #[test]
    fn non_canonical_authority_is_not_framed() {
        let mut p = place();
        p.auth.sig.clear();
        assert!(encode_place(&p).is_err(), "empty signature");
        p.auth.sig = vec![1; 73];
        assert!(encode_place(&p).is_err(), "signature longer than 72");
        let mut c = cancel();
        c.auth.sig = vec![1; 63];
        assert!(encode_cancel(&c).is_err(), "ed25519 signature must be 64");
        c.auth.sig = vec![1; 72];
        assert!(encode_cancel(&c).is_err(), "ed25519 signature must be 64");
        c.auth.pubkey[0] = 0x02;
        assert!(
            encode_cancel(&c).is_ok(),
            "a 72-byte DER under a secp key is fine"
        );
    }

    #[test]
    fn non_canonical_user_id_is_not_framed() {
        let mut p = place();
        p.user_id = String::new();
        assert!(encode_place(&p).is_err());
        p.user_id = "r".repeat(36);
        assert!(encode_place(&p).is_err(), "36 bytes leaves no NUL");
        p.user_id = "r".repeat(35);
        assert!(encode_place(&p).is_ok());
        p.user_id = "r\0x".into();
        assert!(
            encode_place(&p).is_err(),
            "an inner NUL would truncate in the enclave"
        );
    }

    #[test]
    fn side_blobs_split_back_into_what_was_framed() {
        let blobs = vec![vec![1u8], vec![2u8; 300], vec![3u8, 4]];
        let framed = frame_side_blobs(&blobs).unwrap();
        assert_eq!(split_side_blobs(&framed).unwrap(), blobs);
        assert!(split_side_blobs(&[]).unwrap().is_empty());
        assert!(
            split_side_blobs(&framed[..framed.len() - 1]).is_err(),
            "cut"
        );
        assert!(split_side_blobs(&[0, 0, 0, 0]).is_err(), "an empty blob");
        assert!(split_side_blobs(&[0, 0, 1]).is_err(), "a cut length");
    }
}
