//! Local operator approval for signing requests from peers.
//!
//! Three kinds of signing requests arrive from peers over the p2p signing topic: a Path-A migration
//! delegation, a MRENCLAVE allowlist governance operation, and a reproducible-build proof. This node
//! signs one of them only when its own operator has approved that exact content:
//!
//! - delegation: `(mrenclave_new, ceremony_nonce)`;
//! - governance: `(op, mrenclave, proposed_epoch, prev_allowlist_hash)`;
//! - repro: `(mrenclave)`.
//!
//! An approval names the content and a lifetime (`ttl_secs`, 1..=86400). It may be given before the
//! request arrives (a pre-approval: the request is then signed as soon as it arrives) or after (the
//! request is held, listed as pending, and signed when the matching approval comes). A request whose
//! content has no live approval is held for at most [`PARKED_TTL`]; at most [`MAX_PARKED`] are held
//! and the oldest is dropped first. One approval covers every request with that content during its
//! lifetime (a requester that retries uses a new request id for the same content).
//!
//! Approvals and held requests live in this process only; a restart forgets both.
//!
//! The routes are served on the log admin listener (`--log-propose-listen`, a unix socket at mode
//! 0600). A node started without it cannot be given approvals, so these requests are held and expire
//! unsigned. Requests this node starts itself (through its own admin routes) are not held.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context, Result};
use serde::Deserialize;
use tokio::sync::mpsc;

/// At most this many requests are held; the oldest is dropped to make room.
pub const MAX_PARKED: usize = 64;
/// A held request is dropped this long after it arrived.
pub const PARKED_TTL: Duration = Duration::from_secs(15 * 60);
/// Bounds of an approval's lifetime, in seconds.
pub const MIN_APPROVAL_TTL_SECS: u64 = 1;
pub const MAX_APPROVAL_TTL_SECS: u64 = 86_400;
/// At most this many distinct approvals are live at once.
pub const MAX_APPROVALS: usize = 256;

/// The exact content an approval covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ApprovalKey {
    Delegation {
        mrenclave_new: [u8; 32],
        ceremony_nonce: [u8; 32],
    },
    Governance {
        op: u8,
        mrenclave: [u8; 32],
        proposed_epoch: u64,
        prev_allowlist_hash: [u8; 32],
    },
    Repro {
        mrenclave: [u8; 32],
    },
}

fn op_json(op: u8) -> serde_json::Value {
    match op {
        crate::mrenclave_governance::OP_ADD => "add".into(),
        crate::mrenclave_governance::OP_REMOVE => "remove".into(),
        other => other.into(),
    }
}

impl ApprovalKey {
    pub fn kind(&self) -> &'static str {
        match self {
            ApprovalKey::Delegation { .. } => "delegation",
            ApprovalKey::Governance { .. } => "governance",
            ApprovalKey::Repro { .. } => "repro",
        }
    }

    /// The content as the approve route takes it (`kind` plus the hex fields).
    pub fn content_json(&self) -> serde_json::Value {
        match self {
            ApprovalKey::Delegation {
                mrenclave_new,
                ceremony_nonce,
            } => serde_json::json!({
                "kind": self.kind(),
                "mrenclave_new": hex::encode(mrenclave_new),
                "ceremony_nonce": hex::encode(ceremony_nonce),
            }),
            ApprovalKey::Governance {
                op,
                mrenclave,
                proposed_epoch,
                prev_allowlist_hash,
            } => serde_json::json!({
                "kind": self.kind(),
                "op": op_json(*op),
                "mrenclave": hex::encode(mrenclave),
                "proposed_epoch": proposed_epoch,
                "prev_allowlist_hash": hex::encode(prev_allowlist_hash),
            }),
            ApprovalKey::Repro { mrenclave } => serde_json::json!({
                "kind": self.kind(),
                "mrenclave": hex::encode(mrenclave),
            }),
        }
    }
}

/// A peer's request that passed the transport checks, with what signing it later needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParkedRequest {
    pub request_id: String,
    pub key: ApprovalKey,
    /// the peer that relayed it (for the operator's listing)
    pub from_peer: String,
    pub received: Instant,
}

/// What [`SigningApprovals::admit`] decided for an arriving request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// a live approval covers it: sign now
    SignNow,
    /// held until an approval comes or it expires
    Parked,
    /// the same request id is already held
    AlreadyParked,
}

/// What an approval did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Approved {
    /// held requests with this content handed to the node loop for signing
    pub released: usize,
    /// held requests with this content the node loop could not take now (they stay held)
    pub not_released: usize,
}

#[derive(Debug, Default)]
struct State {
    /// content -> when its approval ends
    approved: HashMap<ApprovalKey, Instant>,
    /// held requests, oldest first
    parked: VecDeque<ParkedRequest>,
}

impl State {
    fn prune(&mut self, now: Instant) {
        self.approved.retain(|_, until| *until > now);
        self.parked
            .retain(|p| now.saturating_duration_since(p.received) < PARKED_TTL);
    }
}

/// This node's approvals and held requests, shared by the admin routes and the p2p node loop.
#[derive(Debug)]
pub struct SigningApprovals {
    state: Mutex<State>,
    /// approved held requests go to the p2p node loop, which signs and publishes them
    release: mpsc::Sender<ParkedRequest>,
}

impl SigningApprovals {
    /// The shared book and the receiving end the p2p node loop drains.
    pub fn new() -> (Arc<Self>, mpsc::Receiver<ParkedRequest>) {
        let (tx, rx) = mpsc::channel(MAX_PARKED);
        (
            Arc::new(SigningApprovals {
                state: Mutex::new(State::default()),
                release: tx,
            }),
            rx,
        )
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // The state is a cache of operator decisions with no cross-field invariant a panicked holder
        // could have half-written, so a poisoned lock is recovered rather than propagated.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn admit(&self, req: ParkedRequest) -> Admission {
        self.admit_at(req, Instant::now())
    }

    pub fn admit_at(&self, req: ParkedRequest, now: Instant) -> Admission {
        let mut s = self.lock();
        s.prune(now);
        if s.approved.get(&req.key).is_some_and(|until| *until > now) {
            return Admission::SignNow;
        }
        if s.parked.iter().any(|p| p.request_id == req.request_id) {
            return Admission::AlreadyParked;
        }
        while s.parked.len() >= MAX_PARKED {
            if let Some(old) = s.parked.pop_front() {
                tracing::warn!(
                    req_id = %old.request_id,
                    kind = old.key.kind(),
                    "signing request held for operator approval dropped: too many held"
                );
            }
        }
        s.parked.push_back(req);
        Admission::Parked
    }

    pub fn approve(&self, key: ApprovalKey, ttl: Duration) -> Result<Approved> {
        self.approve_at(key, ttl, Instant::now())
    }

    pub fn approve_at(&self, key: ApprovalKey, ttl: Duration, now: Instant) -> Result<Approved> {
        check_ttl(ttl.as_secs())?;
        ensure!(
            ttl.subsec_nanos() == 0,
            "the approval lifetime is whole seconds"
        );
        let until = now
            .checked_add(ttl)
            .context("the approval lifetime is out of range")?;
        let mut s = self.lock();
        s.prune(now);
        if !s.approved.contains_key(&key) && s.approved.len() >= MAX_APPROVALS {
            bail!("{MAX_APPROVALS} approvals are already live; wait for some to expire");
        }
        s.approved.insert(key, until);
        let mut out = Approved {
            released: 0,
            not_released: 0,
        };
        let mut keep = VecDeque::with_capacity(s.parked.len());
        while let Some(p) = s.parked.pop_front() {
            if p.key != key {
                keep.push_back(p);
                continue;
            }
            match self.release.try_send(p) {
                Ok(()) => out.released += 1,
                Err(e) => {
                    out.not_released += 1;
                    keep.push_back(e.into_inner());
                }
            }
        }
        s.parked = keep;
        Ok(out)
    }

    /// The held requests and the live approvals, for the operator.
    pub fn pending(&self) -> serde_json::Value {
        self.pending_at(Instant::now())
    }

    pub fn pending_at(&self, now: Instant) -> serde_json::Value {
        let mut s = self.lock();
        s.prune(now);
        let pending: Vec<serde_json::Value> = s
            .parked
            .iter()
            .map(|p| {
                let age = now.saturating_duration_since(p.received);
                let mut v = p.key.content_json();
                v["request_id"] = p.request_id.clone().into();
                v["from_peer"] = p.from_peer.clone().into();
                v["age_secs"] = age.as_secs().into();
                v["expires_in_secs"] = PARKED_TTL.saturating_sub(age).as_secs().into();
                v
            })
            .collect();
        let mut approvals: Vec<(Instant, serde_json::Value)> = s
            .approved
            .iter()
            .map(|(k, until)| {
                let mut v = k.content_json();
                v["expires_in_secs"] = until.saturating_duration_since(now).as_secs().into();
                (*until, v)
            })
            .collect();
        approvals.sort_by_key(|(until, _)| *until);
        serde_json::json!({
            "pending": pending,
            "approvals": approvals.into_iter().map(|(_, v)| v).collect::<Vec<_>>(),
        })
    }
}

fn check_ttl(ttl_secs: u64) -> Result<()> {
    ensure!(
        (MIN_APPROVAL_TTL_SECS..=MAX_APPROVAL_TTL_SECS).contains(&ttl_secs),
        "ttl_secs must be {MIN_APPROVAL_TTL_SECS}..={MAX_APPROVAL_TTL_SECS}, got {ttl_secs}"
    );
    Ok(())
}

/// Exactly 64 hex digits (either case), nothing else: no prefix, no whitespace.
pub fn strict_hex32(name: &str, s: &str) -> Result<[u8; 32]> {
    ensure!(
        s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()),
        "{name} must be exactly 64 hex digits (32 bytes, no 0x prefix)"
    );
    let v = hex::decode(s).with_context(|| format!("{name} is not hex"))?;
    v.try_into()
        .map_err(|_| anyhow::anyhow!("{name} must be 32 bytes"))
}

/// The approve route's body.
#[derive(Debug, Default, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct ApproveReq {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mrenclave_new: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ceremony_nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mrenclave: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposed_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_allowlist_hash: Option<String>,
    pub ttl_secs: u64,
}

/// Validate an approve body: the kind, exactly that kind's fields (strict hex), and the lifetime.
pub fn parse_approve(r: &ApproveReq) -> Result<(ApprovalKey, Duration)> {
    check_ttl(r.ttl_secs)?;
    let present = |name: &'static str, set: bool| set.then_some(name);
    let given: Vec<&str> = [
        present("mrenclave_new", r.mrenclave_new.is_some()),
        present("ceremony_nonce", r.ceremony_nonce.is_some()),
        present("op", r.op.is_some()),
        present("mrenclave", r.mrenclave.is_some()),
        present("proposed_epoch", r.proposed_epoch.is_some()),
        present("prev_allowlist_hash", r.prev_allowlist_hash.is_some()),
    ]
    .into_iter()
    .flatten()
    .collect();
    let allowed: &[&str] = match r.kind.as_str() {
        "delegation" => &["mrenclave_new", "ceremony_nonce"],
        "governance" => &["op", "mrenclave", "proposed_epoch", "prev_allowlist_hash"],
        "repro" => &["mrenclave"],
        other => bail!("kind must be \"delegation\", \"governance\" or \"repro\", got {other:?}"),
    };
    if let Some(extra) = given.iter().find(|f| !allowed.contains(f)) {
        bail!("{extra} is not a field of a {} approval", r.kind);
    }
    if let Some(missing) = allowed.iter().find(|f| !given.contains(f)) {
        bail!("a {} approval needs {missing}", r.kind);
    }
    let req = |o: &Option<String>, name: &str| -> Result<String> {
        o.clone().with_context(|| format!("missing {name}"))
    };
    let key = match r.kind.as_str() {
        "delegation" => ApprovalKey::Delegation {
            mrenclave_new: strict_hex32("mrenclave_new", &req(&r.mrenclave_new, "mrenclave_new")?)?,
            ceremony_nonce: strict_hex32(
                "ceremony_nonce",
                &req(&r.ceremony_nonce, "ceremony_nonce")?,
            )?,
        },
        "governance" => ApprovalKey::Governance {
            op: crate::log_allowlist::parse_op(&req(&r.op, "op")?)?,
            mrenclave: strict_hex32("mrenclave", &req(&r.mrenclave, "mrenclave")?)?,
            proposed_epoch: r.proposed_epoch.context("missing proposed_epoch")?,
            prev_allowlist_hash: strict_hex32(
                "prev_allowlist_hash",
                &req(&r.prev_allowlist_hash, "prev_allowlist_hash")?,
            )?,
        },
        _ => ApprovalKey::Repro {
            mrenclave: strict_hex32("mrenclave", &req(&r.mrenclave, "mrenclave")?)?,
        },
    };
    Ok((key, Duration::from_secs(r.ttl_secs)))
}

/// Approve from a raw body; the answer the route returns.
pub fn approve_body(a: &SigningApprovals, body: &[u8]) -> Result<serde_json::Value> {
    let r: ApproveReq = serde_json::from_slice(body).map_err(|e| anyhow::anyhow!("body: {e}"))?;
    let (key, ttl) = parse_approve(&r)?;
    let out = a.approve(key, ttl)?;
    tracing::warn!(
        content = %key.content_json(),
        ttl_secs = ttl.as_secs(),
        released = out.released,
        not_released = out.not_released,
        "signing approval: local operator approved content for peer signing requests"
    );
    let mut v = key.content_json();
    v["status"] = "approved".into();
    v["ttl_secs"] = ttl.as_secs().into();
    v["released"] = out.released.into();
    v["not_released"] = out.not_released.into();
    Ok(v)
}

/// `POST /v1/admin/signing-approvals` (approve content) and `GET /v1/admin/signing-approvals/pending`
/// (held requests and live approvals). Merged into the log admin listener's router.
pub fn router(a: Arc<SigningApprovals>) -> axum::Router {
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    let a1 = a.clone();
    axum::Router::new()
        .route(
            "/v1/admin/signing-approvals",
            axum::routing::post(move |body: axum::body::Bytes| {
                let a = a1.clone();
                async move {
                    match approve_body(&a, &body) {
                        Ok(v) => axum::Json(v).into_response(),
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
            "/v1/admin/signing-approvals/pending",
            axum::routing::get(move || {
                let a = a.clone();
                async move { axum::Json(a.pending()) }
            }),
        )
}

/// `signing-approve`: validate locally, then one call to this node's log admin listener.
pub async fn cli_approve(admin: &str, r: &ApproveReq) -> Result<()> {
    parse_approve(r)?;
    let body = serde_json::to_string(r)?;
    let (code, out) =
        crate::admin_listen::admin_call(admin, "POST", "/v1/admin/signing-approvals", Some(&body))
            .await?;
    ensure!(code == 200, "the log admin listener answered {code}: {out}");
    println!("{out}");
    Ok(())
}

/// `signing-pending`: list the held requests and live approvals.
pub async fn cli_pending(admin: &str) -> Result<()> {
    let (code, out) =
        crate::admin_listen::admin_call(admin, "GET", "/v1/admin/signing-approvals/pending", None)
            .await?;
    ensure!(code == 200, "the log admin listener answered {code}: {out}");
    match serde_json::from_str::<serde_json::Value>(&out) {
        Ok(v) => println!("{}", serde_json::to_string_pretty(&v)?),
        Err(_) => println!("{out}"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const M: [u8; 32] = [0x11; 32];
    const N: [u8; 32] = [0x22; 32];
    const H: [u8; 32] = [0x33; 32];

    fn deleg() -> ApprovalKey {
        ApprovalKey::Delegation {
            mrenclave_new: M,
            ceremony_nonce: N,
        }
    }
    fn gov() -> ApprovalKey {
        ApprovalKey::Governance {
            op: 1,
            mrenclave: M,
            proposed_epoch: 7,
            prev_allowlist_hash: H,
        }
    }
    fn repro() -> ApprovalKey {
        ApprovalKey::Repro { mrenclave: M }
    }
    fn req(id: &str, key: ApprovalKey, at: Instant) -> ParkedRequest {
        ParkedRequest {
            request_id: id.into(),
            key,
            from_peer: "peer".into(),
            received: at,
        }
    }
    fn flip(mut a: [u8; 32]) -> [u8; 32] {
        a[31] ^= 1;
        a
    }

    #[test]
    fn approve_then_request_signs_now() {
        let (a, mut rx) = SigningApprovals::new();
        let t = Instant::now();
        for k in [deleg(), gov(), repro()] {
            let out = a.approve_at(k, Duration::from_secs(60), t).unwrap();
            assert_eq!(out.released, 0);
            assert_eq!(a.admit_at(req("r1", k, t), t), Admission::SignNow);
        }
        assert!(
            rx.try_recv().is_err(),
            "nothing is released by a pre-approval"
        );
        assert_eq!(a.pending_at(t)["pending"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn an_unapproved_request_is_held_not_signed() {
        let (a, _rx) = SigningApprovals::new();
        let t = Instant::now();
        assert_eq!(a.admit_at(req("r1", gov(), t), t), Admission::Parked);
        assert_eq!(a.admit_at(req("r1", gov(), t), t), Admission::AlreadyParked);
        let p = a.pending_at(t);
        let list = p["pending"].as_array().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0]["kind"], "governance");
        assert_eq!(list[0]["op"], "add");
        assert_eq!(list[0]["request_id"], "r1");
        assert_eq!(list[0]["mrenclave"], hex::encode(M));
    }

    #[test]
    fn request_then_approve_releases_the_held_one() {
        let (a, mut rx) = SigningApprovals::new();
        let t = Instant::now();
        assert_eq!(a.admit_at(req("r1", deleg(), t), t), Admission::Parked);
        assert_eq!(a.admit_at(req("r2", repro(), t), t), Admission::Parked);
        let out = a.approve_at(deleg(), Duration::from_secs(60), t).unwrap();
        assert_eq!(
            out,
            Approved {
                released: 1,
                not_released: 0
            }
        );
        let got = rx.try_recv().unwrap();
        assert_eq!(got.request_id, "r1");
        assert_eq!(got.key, deleg());
        assert!(rx.try_recv().is_err());
        // the other content stays held
        let p = a.pending_at(t);
        let list = p["pending"].as_array().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0]["request_id"], "r2");
    }

    #[test]
    fn different_content_does_not_match() {
        let t = Instant::now();
        let variants = [
            (
                deleg(),
                vec![
                    ApprovalKey::Delegation {
                        mrenclave_new: flip(M),
                        ceremony_nonce: N,
                    },
                    ApprovalKey::Delegation {
                        mrenclave_new: M,
                        ceremony_nonce: flip(N),
                    },
                ],
            ),
            (
                gov(),
                vec![
                    ApprovalKey::Governance {
                        op: 2,
                        mrenclave: M,
                        proposed_epoch: 7,
                        prev_allowlist_hash: H,
                    },
                    ApprovalKey::Governance {
                        op: 1,
                        mrenclave: flip(M),
                        proposed_epoch: 7,
                        prev_allowlist_hash: H,
                    },
                    ApprovalKey::Governance {
                        op: 1,
                        mrenclave: M,
                        proposed_epoch: 8,
                        prev_allowlist_hash: H,
                    },
                    ApprovalKey::Governance {
                        op: 1,
                        mrenclave: M,
                        proposed_epoch: 7,
                        prev_allowlist_hash: flip(H),
                    },
                    // same measurement, other kind
                    repro(),
                ],
            ),
            (
                repro(),
                vec![
                    ApprovalKey::Repro { mrenclave: flip(M) },
                    ApprovalKey::Delegation {
                        mrenclave_new: M,
                        ceremony_nonce: [0; 32],
                    },
                ],
            ),
        ];
        for (approved, others) in variants {
            let (a, mut rx) = SigningApprovals::new();
            for (i, o) in others.iter().enumerate() {
                assert_eq!(
                    a.admit_at(req(&format!("held{i}"), *o, t), t),
                    Admission::Parked
                );
            }
            let out = a.approve_at(approved, Duration::from_secs(60), t).unwrap();
            assert_eq!(out.released, 0, "{approved:?} released another content");
            assert!(rx.try_recv().is_err());
            for (i, o) in others.iter().enumerate() {
                assert_eq!(
                    a.admit_at(req(&format!("new{i}"), *o, t), t),
                    Admission::Parked,
                    "{approved:?} covered {o:?}"
                );
            }
        }
    }

    #[test]
    fn an_expired_approval_does_not_sign() {
        let (a, mut rx) = SigningApprovals::new();
        let t = Instant::now();
        a.approve_at(gov(), Duration::from_secs(10), t).unwrap();
        let later = t + Duration::from_secs(10);
        assert_eq!(
            a.admit_at(req("r1", gov(), later), later),
            Admission::Parked
        );
        assert!(rx.try_recv().is_err());
        assert_eq!(
            a.pending_at(later)["approvals"].as_array().unwrap().len(),
            0,
            "the expired approval is pruned"
        );
        let just_before = t + Duration::from_secs(9);
        let (b, _rx) = SigningApprovals::new();
        b.approve_at(gov(), Duration::from_secs(10), t).unwrap();
        assert_eq!(
            b.admit_at(req("r1", gov(), just_before), just_before),
            Admission::SignNow
        );
    }

    #[test]
    fn approval_lifetime_is_bounded() {
        let (a, _rx) = SigningApprovals::new();
        let t = Instant::now();
        assert!(a.approve_at(gov(), Duration::from_secs(0), t).is_err());
        assert!(a
            .approve_at(gov(), Duration::from_secs(MAX_APPROVAL_TTL_SECS + 1), t)
            .is_err());
        assert!(a.approve_at(gov(), Duration::from_millis(1500), t).is_err());
        assert!(a.approve_at(gov(), Duration::from_secs(1), t).is_ok());
        assert!(a
            .approve_at(gov(), Duration::from_secs(MAX_APPROVAL_TTL_SECS), t)
            .is_ok());
    }

    #[test]
    fn live_approvals_are_capped() {
        let (a, _rx) = SigningApprovals::new();
        let t = Instant::now();
        for i in 0..MAX_APPROVALS {
            let mut m = [0u8; 32];
            m[..8].copy_from_slice(&(i as u64).to_be_bytes());
            a.approve_at(
                ApprovalKey::Repro { mrenclave: m },
                Duration::from_secs(60),
                t,
            )
            .unwrap();
        }
        assert!(a.approve_at(repro(), Duration::from_secs(60), t).is_err());
        // renewing a live one is not a new entry
        let m0 = [0u8; 32];
        assert!(a
            .approve_at(
                ApprovalKey::Repro { mrenclave: m0 },
                Duration::from_secs(60),
                t
            )
            .is_ok());
        // once they expire there is room again
        let later = t + Duration::from_secs(61);
        assert!(a
            .approve_at(repro(), Duration::from_secs(60), later)
            .is_ok());
    }

    #[test]
    fn held_requests_are_capped_oldest_first() {
        let (a, mut rx) = SigningApprovals::new();
        let t = Instant::now();
        for i in 0..MAX_PARKED + 3 {
            let mut m = [0u8; 32];
            m[0] = i as u8;
            let at = t + Duration::from_millis(i as u64);
            a.admit_at(
                req(&format!("r{i}"), ApprovalKey::Repro { mrenclave: m }, at),
                at,
            );
        }
        let now = t + Duration::from_secs(1);
        let p = a.pending_at(now);
        let list = p["pending"].as_array().unwrap();
        assert_eq!(list.len(), MAX_PARKED);
        assert_eq!(list[0]["request_id"], "r3", "the three oldest were dropped");
        // approving a dropped one's content releases nothing
        let mut m = [0u8; 32];
        m[0] = 0;
        let out = a
            .approve_at(
                ApprovalKey::Repro { mrenclave: m },
                Duration::from_secs(60),
                now,
            )
            .unwrap();
        assert_eq!(out.released, 0);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn held_requests_expire() {
        let (a, mut rx) = SigningApprovals::new();
        let t = Instant::now();
        a.admit_at(req("r1", gov(), t), t);
        let later = t + PARKED_TTL;
        assert_eq!(a.pending_at(later)["pending"].as_array().unwrap().len(), 0);
        let out = a.approve_at(gov(), Duration::from_secs(60), later).unwrap();
        assert_eq!(out.released, 0, "an expired held request is not signed");
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn one_approval_releases_every_held_request_with_that_content() {
        let (a, mut rx) = SigningApprovals::new();
        let t = Instant::now();
        a.admit_at(req("r1", repro(), t), t);
        a.admit_at(req("r2", repro(), t), t);
        let out = a.approve_at(repro(), Duration::from_secs(60), t).unwrap();
        assert_eq!(out.released, 2);
        let ids: Vec<String> = (0..2).map(|_| rx.try_recv().unwrap().request_id).collect();
        assert_eq!(ids, vec!["r1", "r2"]);
    }

    #[test]
    fn a_closed_node_loop_keeps_the_request_held() {
        let (a, rx) = SigningApprovals::new();
        drop(rx);
        let t = Instant::now();
        a.admit_at(req("r1", repro(), t), t);
        let out = a.approve_at(repro(), Duration::from_secs(60), t).unwrap();
        assert_eq!(
            out,
            Approved {
                released: 0,
                not_released: 1
            }
        );
        assert_eq!(a.pending_at(t)["pending"].as_array().unwrap().len(), 1);
    }

    fn body(v: serde_json::Value) -> Result<(ApprovalKey, Duration)> {
        let r: ApproveReq = serde_json::from_value(v).map_err(|e| anyhow::anyhow!("{e}"))?;
        parse_approve(&r)
    }

    #[test]
    fn approve_bodies_are_validated() {
        let m = hex::encode(M);
        let n = hex::encode(N);
        let h = hex::encode(H);
        assert_eq!(
            body(serde_json::json!({"kind":"delegation","mrenclave_new":m,"ceremony_nonce":n,"ttl_secs":60}))
                .unwrap(),
            (deleg(), Duration::from_secs(60))
        );
        assert_eq!(
            body(
                serde_json::json!({"kind":"governance","op":"add","mrenclave":m,
                "proposed_epoch":7,"prev_allowlist_hash":h,"ttl_secs":60})
            )
            .unwrap()
            .0,
            gov()
        );
        assert_eq!(
            body(serde_json::json!({"kind":"repro","mrenclave":m.to_uppercase(),"ttl_secs":1}))
                .unwrap()
                .0,
            repro()
        );
        let bad = [
            // kind
            serde_json::json!({"kind":"withdrawal","mrenclave":m,"ttl_secs":60}),
            serde_json::json!({"mrenclave":m,"ttl_secs":60}),
            // ttl
            serde_json::json!({"kind":"repro","mrenclave":m,"ttl_secs":0}),
            serde_json::json!({"kind":"repro","mrenclave":m,"ttl_secs":86401}),
            serde_json::json!({"kind":"repro","mrenclave":m,"ttl_secs":-1}),
            serde_json::json!({"kind":"repro","mrenclave":m}),
            // hex: length, prefix, non-hex, whitespace
            serde_json::json!({"kind":"repro","mrenclave":&m[..62],"ttl_secs":60}),
            serde_json::json!({"kind":"repro","mrenclave":format!("{m}00"),"ttl_secs":60}),
            serde_json::json!({"kind":"repro","mrenclave":format!("0x{}", &m[..62]),"ttl_secs":60}),
            serde_json::json!({"kind":"repro","mrenclave":format!("0x{m}"),"ttl_secs":60}),
            serde_json::json!({"kind":"repro","mrenclave":format!("{}zz", &m[..62]),"ttl_secs":60}),
            serde_json::json!({"kind":"repro","mrenclave":format!(" {}", &m[..63]),"ttl_secs":60}),
            // fields of another kind, missing fields, unknown fields
            serde_json::json!({"kind":"repro","mrenclave":m,"ceremony_nonce":n,"ttl_secs":60}),
            serde_json::json!({"kind":"delegation","mrenclave_new":m,"ttl_secs":60}),
            serde_json::json!({"kind":"delegation","mrenclave":m,"ceremony_nonce":n,"ttl_secs":60}),
            serde_json::json!({"kind":"governance","op":"add","mrenclave":m,"prev_allowlist_hash":h,"ttl_secs":60}),
            serde_json::json!({"kind":"governance","op":"set","mrenclave":m,"proposed_epoch":7,"prev_allowlist_hash":h,"ttl_secs":60}),
            serde_json::json!({"kind":"governance","op":"1","mrenclave":m,"proposed_epoch":7,"prev_allowlist_hash":h,"ttl_secs":60}),
            serde_json::json!({"kind":"repro","mrenclave":m,"ttl_secs":60,"extra":1}),
        ];
        for b in bad {
            assert!(body(b.clone()).is_err(), "accepted {b}");
        }
    }

    /// The routes, through the admin listener's unix-socket form: a bad body is refused with 400 and
    /// changes nothing; a good one approves and releases the held request; the listing shows both.
    #[tokio::test]
    async fn the_routes_through_the_admin_socket() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock = dir.path().join("log.sock");
        let (a, mut rx) = SigningApprovals::new();
        a.admit(req("held-1", repro(), Instant::now()));
        let (s2, app) = (sock.clone(), router(a.clone()));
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
        let (c, b) =
            crate::admin_listen::admin_call(s, "GET", "/v1/admin/signing-approvals/pending", None)
                .await
                .unwrap();
        assert_eq!(c, 200, "{b}");
        assert!(b.contains("held-1") && b.contains("\"repro\""), "{b}");

        let m = hex::encode(M);
        for bad in [
            serde_json::json!({"kind":"repro","mrenclave":&m[..60],"ttl_secs":60}),
            serde_json::json!({"kind":"repro","mrenclave":m,"ttl_secs":0}),
            serde_json::json!({"kind":"nope","mrenclave":m,"ttl_secs":60}),
        ] {
            let (c, b) = crate::admin_listen::admin_call(
                s,
                "POST",
                "/v1/admin/signing-approvals",
                Some(&bad.to_string()),
            )
            .await
            .unwrap();
            assert_eq!(c, 400, "{bad} -> {b}");
        }
        assert!(rx.try_recv().is_err(), "a refused body releases nothing");

        let good = serde_json::json!({"kind":"repro","mrenclave":m,"ttl_secs":60}).to_string();
        let (c, b) =
            crate::admin_listen::admin_call(s, "POST", "/v1/admin/signing-approvals", Some(&good))
                .await
                .unwrap();
        assert_eq!(c, 200, "{b}");
        assert!(b.contains("\"released\":1"), "{b}");
        assert_eq!(rx.try_recv().unwrap().request_id, "held-1");

        let (_, b) =
            crate::admin_listen::admin_call(s, "GET", "/v1/admin/signing-approvals/pending", None)
                .await
                .unwrap();
        let v: serde_json::Value = serde_json::from_str(&b).unwrap();
        assert_eq!(v["pending"].as_array().unwrap().len(), 0);
        assert_eq!(v["approvals"][0]["kind"], "repro");
    }
}
