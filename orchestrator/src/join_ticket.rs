//! The governance join ticket: how a node with no signer set adopts a set at epoch > 1.
//!
//! The enclave seals such a set only under k governance roles' signatures over the set's epoch
//! descriptor extended by this node's AccountID and a single-use nonce its enclave issued for this
//! join (`membership_canonical::compute_membership_join_ticket_digest`). The nonce lives in enclave
//! memory only: a new issue replaces it, the seal consumes it, a restart forgets it.
//!
//! The flow on the joining node:
//! 1. The join brain has a current-epoch bundle it would import. It asks its enclave for a join
//!    nonce (once per set: a second issue would void a ticket already being signed) and records the
//!    ticket request: every field the roles sign, in readable form.
//! 2. The operator reads it (`join-ticket-pending`), the roles sign it (`sign-join-ticket`, through
//!    `scripts/gov-roles.sh sign`), `gov-combine-sigs` assembles the bundle.
//! 3. The operator hands the bundle back (`join-ticket-supply`); the join brain imports with it.
//!
//! Nothing here is trusted: the enclave recomputes the digest with the nonce it holds and verifies
//! the signatures against its baked governance roles. A wrong or stale ticket only fails the import.

use std::sync::{Arc, Mutex};

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};

use crate::membership_canonical::{
    compute_membership_join_ticket_digest, compute_set_hash, SignerEntry,
};

/// The enclave route that issues a fresh join nonce (replacing any live one).
pub const JOIN_NONCE_PATH: &str = "/v1/admin/signerlist/join-nonce";

/// Everything the governance roles sign for one join, in the form an operator reads.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct JoinTicketRequest {
    /// The cluster escrow, r-address.
    pub escrow: String,
    /// The epoch of the set the node adopts.
    pub authority_epoch: u64,
    /// The hash-chain link of that epoch, hex (32 bytes).
    pub prev_epoch_hash: String,
    /// The descriptor op of that epoch (1 add, 2 remove, 3 set).
    pub op: u8,
    /// The descriptor's member (the added MRENCLAVE for an add, else zero), hex (32 bytes).
    pub new_member_mrenclave: String,
    /// The set, r-addresses (weight 1 each).
    pub authority_signers: Vec<String>,
    pub authority_quorum: u32,
    /// The joining node's own signing account, r-address.
    pub joiner: String,
    /// The nonce its enclave issued for this join, hex (32 bytes).
    pub join_nonce: String,
    /// The digest the roles sign, hex: recomputed from the fields above by every reader.
    pub ticket_digest: String,
}

fn hex_n<const N: usize>(name: &str, h: &str) -> Result<[u8; N]> {
    ensure!(
        h.len() == 2 * N && h.bytes().all(|c| c.is_ascii_hexdigit()),
        "{name} must be {N} bytes of hex"
    );
    let b = hex::decode(h).with_context(|| format!("{name} must be hex"))?;
    b.try_into()
        .map_err(|_| anyhow::anyhow!("{name} must be {N} bytes"))
}

fn account(name: &str, r: &str) -> Result<[u8; 20]> {
    crate::xrpl_signer::decode_xrpl_address(r)
        .with_context(|| format!("{name} {r:?} is not a valid r-address"))
}

impl JoinTicketRequest {
    /// The ticket digest, computed from the fields (never from `ticket_digest`).
    pub fn compute_digest(&self) -> Result<[u8; 32]> {
        ensure!((1..=3).contains(&self.op), "op must be 1, 2 or 3");
        ensure!(
            self.authority_epoch > 1,
            "a join ticket is for an epoch > 1 (genesis seals on its descriptor)"
        );
        ensure!(
            !self.authority_signers.is_empty() && self.authority_quorum > 0,
            "the set and its quorum must be non-empty"
        );
        let escrow = account("escrow", &self.escrow)?;
        let prev = hex_n::<32>("prev_epoch_hash", &self.prev_epoch_hash)?;
        let member = hex_n::<32>("new_member_mrenclave", &self.new_member_mrenclave)?;
        let joiner = account("joiner", &self.joiner)?;
        let nonce = hex_n::<32>("join_nonce", &self.join_nonce)?;
        let mut entries = Vec::with_capacity(self.authority_signers.len());
        for r in &self.authority_signers {
            entries.push(SignerEntry {
                account_id: account("signer", r)?,
                weight: 1,
            });
        }
        ensure!(
            entries.iter().any(|e| e.account_id == joiner),
            "the joiner is not in the set it joins"
        );
        let set_hash = compute_set_hash(&entries, self.authority_quorum);
        Ok(compute_membership_join_ticket_digest(
            self.op,
            &escrow,
            self.authority_epoch,
            &prev,
            &set_hash,
            &member,
            &joiner,
            &nonce,
        ))
    }

    /// The digest, after checking the recorded one agrees with the fields.
    pub fn checked_digest(&self) -> Result<[u8; 32]> {
        let d = self.compute_digest()?;
        ensure!(
            hex::encode(d) == self.ticket_digest.to_ascii_lowercase(),
            "ticket_digest does not match the fields: refusing to sign or use it"
        );
        Ok(d)
    }

    /// True iff `other` names the same set (every field but the nonce and the digest).
    pub fn same_set(&self, other: &JoinTicketRequest) -> bool {
        self.escrow == other.escrow
            && self.authority_epoch == other.authority_epoch
            && self
                .prev_epoch_hash
                .eq_ignore_ascii_case(&other.prev_epoch_hash)
            && self.op == other.op
            && self
                .new_member_mrenclave
                .eq_ignore_ascii_case(&other.new_member_mrenclave)
            && self.authority_signers == other.authority_signers
            && self.authority_quorum == other.authority_quorum
            && self.joiner == other.joiner
    }
}

/// The operator's answer: the combined role signatures for the outstanding request.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinTicketSupply {
    pub authority_epoch: u64,
    pub join_nonce: String,
    /// `descriptor_sigs_hex` from `gov-combine-sigs`.
    pub descriptor_sigs: String,
}

#[derive(Default)]
struct Inner {
    request: Option<JoinTicketRequest>,
    sigs_hex: Option<String>,
}

/// The joining node's one outstanding ticket request and the signatures supplied for it.
#[derive(Default)]
pub struct JoinTickets {
    inner: Mutex<Inner>,
}

impl JoinTickets {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn pending(&self) -> Option<JoinTicketRequest> {
        self.lock().request.clone()
    }

    /// True iff no request is outstanding for this set: the caller then issues a nonce and records
    /// a new request. A request for the same set keeps its nonce, so a ticket being signed for it
    /// stays good.
    pub fn needs_nonce(&self, want: &JoinTicketRequest) -> bool {
        !matches!(&self.lock().request, Some(r) if r.same_set(want))
    }

    /// Record a new request (with its nonce and digest); any signatures for an older one are dropped.
    pub fn set_request(&self, r: JoinTicketRequest) {
        let mut g = self.lock();
        g.request = Some(r);
        g.sigs_hex = None;
    }

    /// Take the operator's signatures, for the outstanding request only.
    pub fn supply(&self, s: &JoinTicketSupply) -> Result<()> {
        let sigs = s
            .descriptor_sigs
            .trim_start_matches("0x")
            .to_ascii_lowercase();
        ensure!(
            !sigs.is_empty()
                && sigs.len() % 128 == 0
                && sigs.len() <= 128 * 16
                && sigs.bytes().all(|c| c.is_ascii_hexdigit()),
            "descriptor_sigs must be hex, a non-empty multiple of 64 bytes"
        );
        let mut g = self.lock();
        let Some(r) = g.request.as_ref() else {
            bail!("no join ticket is outstanding on this node");
        };
        ensure!(
            r.authority_epoch == s.authority_epoch,
            "the outstanding request is for epoch {}, not {}",
            r.authority_epoch,
            s.authority_epoch
        );
        ensure!(
            r.join_nonce.eq_ignore_ascii_case(&s.join_nonce),
            "the nonce is not the outstanding one (a ticket signed for an earlier request)"
        );
        g.sigs_hex = Some(sigs);
        Ok(())
    }

    /// The outstanding request with the signatures supplied for it, if any.
    pub fn ticket(&self) -> Option<(JoinTicketRequest, String)> {
        let g = self.lock();
        Some((g.request.clone()?, g.sigs_hex.clone()?))
    }

    /// The enclave no longer holds the nonce (it answered stale): forget the request so the next
    /// bundle issues a fresh one.
    pub fn drop_request(&self) {
        let mut g = self.lock();
        g.request = None;
        g.sigs_hex = None;
    }

    /// The enclave refused the signatures: keep the request, drop them.
    pub fn drop_sigs(&self) {
        self.lock().sigs_hex = None;
    }
}

/// Ask the local enclave for a fresh join nonce. `admin_base` is the loopback enclave base.
pub async fn issue_join_nonce(client: &reqwest::Client, admin_base: &str) -> Result<[u8; 32]> {
    let url = format!("{}{}", admin_base.trim_end_matches('/'), JOIN_NONCE_PATH);
    let body: serde_json::Value = client
        .post(&url)
        .json(&serde_json::json!({}))
        .send()
        .await
        .with_context(|| format!("POST join-nonce to {admin_base}"))?
        .json()
        .await
        .context("join-nonce response body")?;
    ensure!(
        body.get("status").and_then(|v| v.as_str()) == Some("ok"),
        "join-nonce refused: {body}"
    );
    let n = body
        .get("join_nonce")
        .and_then(|v| v.as_str())
        .context("join-nonce response missing `join_nonce`")?;
    hex_n::<32>("join_nonce", n)
}

/// `GET /v1/admin/join-ticket/pending` (the outstanding request, or null) and
/// `POST /v1/admin/join-ticket` (supply its signatures).
pub fn router(book: Arc<JoinTickets>) -> axum::Router {
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    let b1 = book.clone();
    axum::Router::new()
        .route(
            "/v1/admin/join-ticket",
            axum::routing::post(move |body: axum::body::Bytes| {
                let b = b1.clone();
                async move {
                    let r = serde_json::from_slice::<JoinTicketSupply>(&body)
                        .context("bad join ticket body")
                        .and_then(|s| b.supply(&s));
                    match r {
                        Ok(()) => axum::Json(serde_json::json!({"status": "ok"})).into_response(),
                        Err(e) => (
                            StatusCode::BAD_REQUEST,
                            axum::Json(serde_json::json!({
                                "status": "error",
                                "message": format!("{e:#}"),
                            })),
                        )
                            .into_response(),
                    }
                }
            }),
        )
        .route(
            "/v1/admin/join-ticket/pending",
            axum::routing::get(move || {
                let b = book.clone();
                async move { axum::Json(serde_json::to_value(b.pending()).unwrap_or_default()) }
            }),
        )
}

/// `join-ticket-pending`: print the outstanding request (the file `sign-join-ticket` reads).
pub async fn cli_pending(admin: &str) -> Result<()> {
    let (code, out) =
        crate::admin_listen::admin_call(admin, "GET", "/v1/admin/join-ticket/pending", None)
            .await?;
    ensure!(
        code == 200,
        "the join admin listener answered {code}: {out}"
    );
    let v: serde_json::Value = serde_json::from_str(&out).context("pending response")?;
    if v.is_null() {
        println!("null");
        eprintln!("no join ticket is outstanding on this node");
        return Ok(());
    }
    let r: JoinTicketRequest = serde_json::from_value(v).context("pending request shape")?;
    r.checked_digest()?;
    println!("{}", serde_json::to_string_pretty(&r)?);
    Ok(())
}

/// `join-ticket-supply`: hand the combined role signatures to the join brain.
pub async fn cli_supply(admin: &str, s: &JoinTicketSupply) -> Result<()> {
    let body = serde_json::to_string(s)?;
    let (code, out) =
        crate::admin_listen::admin_call(admin, "POST", "/v1/admin/join-ticket", Some(&body))
            .await?;
    ensure!(
        code == 200,
        "the join admin listener answered {code}: {out}"
    );
    println!("{out}");
    Ok(())
}

/// Print every signed field of `r`, for the role holder to read before signing.
pub fn print_request(r: &JoinTicketRequest, digest: &[u8; 32]) {
    println!("authorizing a node to JOIN the signer set (governance join ticket)");
    println!("escrow:              {}", r.escrow);
    println!("epoch:               {}", r.authority_epoch);
    println!("prev_epoch_hash:     {}", r.prev_epoch_hash);
    println!("op / member:         {} / {}", r.op, r.new_member_mrenclave);
    println!("set (quorum {}):", r.authority_quorum);
    for s in &r.authority_signers {
        println!("                     {s}");
    }
    println!("joiner:              {}", r.joiner);
    println!("join nonce:          {}", r.join_nonce);
    println!("ticket_digest:       {}", hex::encode(digest));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::membership_projection::account_id_to_r_address;

    fn req(nonce: u8) -> JoinTicketRequest {
        let signers: Vec<String> = [[0x0a; 20], [0x0b; 20], [0x0c; 20]]
            .iter()
            .map(account_id_to_r_address)
            .collect();
        let mut r = JoinTicketRequest {
            escrow: account_id_to_r_address(&[0x10; 20]),
            authority_epoch: 7,
            prev_epoch_hash: "20".repeat(32),
            op: 3,
            new_member_mrenclave: "00".repeat(32),
            authority_signers: signers.clone(),
            authority_quorum: 2,
            joiner: signers[2].clone(),
            join_nonce: format!("{nonce:02x}").repeat(32),
            ticket_digest: String::new(),
        };
        r.ticket_digest = hex::encode(r.compute_digest().unwrap());
        r
    }

    #[test]
    fn the_digest_binds_every_field_and_is_checked() {
        let base = req(0x60);
        let d = base.checked_digest().unwrap();
        let mut other = base.clone();
        other.join_nonce = "61".repeat(32);
        assert_ne!(other.compute_digest().unwrap(), d, "nonce");
        let mut other = base.clone();
        other.joiner = base.authority_signers[1].clone();
        assert_ne!(other.compute_digest().unwrap(), d, "joiner");
        let mut other = base.clone();
        other.authority_epoch = 8;
        assert_ne!(other.compute_digest().unwrap(), d, "epoch");
        let mut other = base.clone();
        other.authority_quorum = 3;
        assert_ne!(other.compute_digest().unwrap(), d, "quorum");
        // a tampered recorded digest is refused, not signed
        let mut t = base.clone();
        t.ticket_digest = "00".repeat(32);
        assert!(t.checked_digest().is_err());
        // a joiner outside the set, and genesis, are refused
        let mut t = base.clone();
        t.joiner = account_id_to_r_address(&[0x0d; 20]);
        assert!(t.compute_digest().is_err());
        let mut t = base;
        t.authority_epoch = 1;
        assert!(t.compute_digest().is_err());
    }

    #[test]
    fn the_book_keeps_one_nonce_per_set_and_takes_only_its_signatures() {
        let book = JoinTickets::new();
        let r1 = req(0x60);
        assert!(book.needs_nonce(&r1));
        book.set_request(r1.clone());
        // the same set (any nonce) keeps the outstanding nonce
        assert!(!book.needs_nonce(&req(0x61)));
        // another set needs a new one
        let mut r2 = r1.clone();
        r2.authority_epoch = 8;
        assert!(book.needs_nonce(&r2));

        let sigs = "ab".repeat(128);
        let good = JoinTicketSupply {
            authority_epoch: 7,
            join_nonce: r1.join_nonce.clone(),
            descriptor_sigs: sigs.clone(),
        };
        // signatures for an earlier nonce, another epoch, or malformed: refused
        for bad in [
            JoinTicketSupply {
                join_nonce: "61".repeat(32),
                ..good.clone()
            },
            JoinTicketSupply {
                authority_epoch: 6,
                ..good.clone()
            },
            JoinTicketSupply {
                descriptor_sigs: "ab".repeat(63),
                ..good.clone()
            },
            JoinTicketSupply {
                descriptor_sigs: String::new(),
                ..good.clone()
            },
        ] {
            assert!(book.supply(&bad).is_err(), "{bad:?}");
        }
        assert!(book.ticket().is_none());
        book.supply(&good).unwrap();
        assert_eq!(book.ticket().unwrap().1, sigs);
        // refused signatures are dropped, the request kept
        book.drop_sigs();
        assert!(book.ticket().is_none() && book.pending().is_some());
        // a new request drops the old signatures
        book.supply(&good).unwrap();
        book.set_request(req(0x62));
        assert!(book.ticket().is_none());
        // a stale answer forgets the request
        book.drop_request();
        assert!(book.pending().is_none() && book.needs_nonce(&r1));
    }

    #[test]
    fn no_request_takes_no_signatures() {
        let book = JoinTickets::new();
        let s = JoinTicketSupply {
            authority_epoch: 7,
            join_nonce: "60".repeat(32),
            descriptor_sigs: "ab".repeat(64),
        };
        assert!(book.supply(&s).is_err());
    }

    /// The routes through the admin listener's unix-socket form.
    #[tokio::test]
    async fn the_routes_through_the_admin_socket() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock = dir.path().join("join.sock");
        let book = JoinTickets::new();
        let (s2, app) = (sock.clone(), router(book.clone()));
        tokio::spawn(async move {
            let _ = crate::admin_listen::serve_admin(
                "join-admin-listen",
                s2.to_str().unwrap(),
                app,
                "join-ticket",
            )
            .await;
        });
        for _ in 0..200 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let s = sock.to_str().unwrap();
        let (c, b) =
            crate::admin_listen::admin_call(s, "GET", "/v1/admin/join-ticket/pending", None)
                .await
                .unwrap();
        assert_eq!((c, b.trim()), (200, "null"));
        let r = req(0x60);
        book.set_request(r.clone());
        let (c, b) =
            crate::admin_listen::admin_call(s, "GET", "/v1/admin/join-ticket/pending", None)
                .await
                .unwrap();
        assert_eq!(c, 200);
        let got: JoinTicketRequest = serde_json::from_str(&b).unwrap();
        assert_eq!(got, r);
        let bad = r#"{"authority_epoch":7,"join_nonce":"00","descriptor_sigs":"ab"}"#;
        let (c, _) = crate::admin_listen::admin_call(s, "POST", "/v1/admin/join-ticket", Some(bad))
            .await
            .unwrap();
        assert_eq!(c, 400);
        assert!(book.ticket().is_none());
        let good = serde_json::to_string(&JoinTicketSupply {
            authority_epoch: 7,
            join_nonce: r.join_nonce.clone(),
            descriptor_sigs: "cd".repeat(128),
        })
        .unwrap();
        let (c, b) =
            crate::admin_listen::admin_call(s, "POST", "/v1/admin/join-ticket", Some(&good))
                .await
                .unwrap();
        assert_eq!(c, 200, "{b}");
        assert_eq!(book.ticket().unwrap().1, "cd".repeat(128));
    }
}
