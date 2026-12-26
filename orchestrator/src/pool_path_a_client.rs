//! HTTP client for Path A pool endpoints (`/v1/pool/ecdh/*`,
//! `/v1/pool/attest/*`, `/v1/pool/frost/share-*-v2`).
//!
//! Paired with the enclave-side handlers added in phases 5c.1–5c.3:
//! ECDH identity, peer DCAP attestation, and v2 (ECDH+AES-GCM) FROST share
//! transport.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The local enclave's answer to an attested-member lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemberLookup {
    /// A live record: the member's verified measurement (hex, no `0x`).
    Attested { mrenclave: String },
    /// No live record (never attested, or older than the record lifetime); `rc` is the
    /// enclave's reason code.
    NotAttested { rc: i64 },
    /// The enclave has no member-attestation route (it predates the feature).
    Unsupported,
}

/// Parse the body of `/v1/pool/attest/member-lookup`.
pub fn parse_member_lookup(v: &Value) -> MemberLookup {
    if v["attested"].as_bool() == Some(true) {
        MemberLookup::Attested {
            mrenclave: v["mrenclave"]
                .as_str()
                .unwrap_or("")
                .trim_start_matches("0x")
                .to_lowercase(),
        }
    } else {
        MemberLookup::NotAttested {
            rc: v["rc"].as_i64().unwrap_or(0),
        }
    }
}

/// Client for the Path A pool REST API at `/v1/pool/*`.
pub struct PoolPathAClient {
    base_url: String,
    client: reqwest::Client,
}

/// Serialized v2 share envelope as returned by
/// `POST /v1/pool/frost/share-export-v2` and accepted by
/// `POST /v1/pool/frost/share-import-v2`. All hex, no `0x` prefix.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareEnvelopeV2 {
    pub ceremony_nonce: String,
    pub iv: String,
    pub ct: String,
    pub tag: String,
    pub sender_pubkey: String,
    pub keygen_cache: String,
    pub threshold: u32,
    pub n_participants: u32,
}

/// Envelope produced by `POST /v1/pool/dkg/round1-export-share-v2` and
/// consumed by `POST /v1/pool/dkg/round2-import-share-v2`. Distinct
/// from `ShareEnvelopeV2` because DKG round-1 shares carry no
/// `keygen_cache` (the cache is being produced by the ceremony, not
/// consumed) and no `threshold`/`n_participants` (already known to
/// the enclave's `dkg_session`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DkgShareEnvelope {
    pub ceremony_nonce: String,
    pub iv: String,
    pub ct: String,
    pub tag: String,
    pub sender_pubkey: String,
}

#[allow(dead_code)]
impl PoolPathAClient {
    pub fn new(base_url: &str) -> Result<Self> {
        crate::http_helpers::ensure_loopback_url(base_url)
            .context("PoolPathAClient requires a loopback enclave URL (O-L4)")?;
        let client = crate::http_helpers::loopback_http_client(std::time::Duration::from_secs(30))
            .context("failed to build reqwest client")?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client,
        })
    }

    // ── ECDH identity ───────────────────────────────────────────

    /// `GET /v1/pool/ecdh/pubkey` → 33-byte compressed secp256k1 pubkey (hex).
    pub async fn ecdh_pubkey(&self) -> Result<String> {
        let v = self.get("/pool/ecdh/pubkey").await?;
        Ok(v["pubkey"]
            .as_str()
            .context("pool/ecdh/pubkey: missing pubkey field")?
            .trim_start_matches("0x")
            .to_string())
    }

    /// `POST /v1/pool/ecdh/rotate` → new 33-byte pubkey (hex).
    #[allow(dead_code)]
    pub async fn ecdh_rotate(&self) -> Result<String> {
        let v = self
            .post("/pool/ecdh/rotate", serde_json::json!({}))
            .await?;
        Ok(v["pubkey"]
            .as_str()
            .context("pool/ecdh/rotate: missing pubkey field")?
            .trim_start_matches("0x")
            .to_string())
    }

    /// `POST /v1/pool/ecdh/report-data` → 64-byte DCAP report_data (hex).
    pub async fn ecdh_report_data(&self, shard_id: u32, group_id_hex: &str) -> Result<String> {
        let v = self
            .post(
                "/pool/ecdh/report-data",
                serde_json::json!({
                    "shard_id": shard_id,
                    "group_id": group_id_hex,
                }),
            )
            .await?;
        Ok(v["report_data"]
            .as_str()
            .context("pool/ecdh/report-data: missing report_data field")?
            .trim_start_matches("0x")
            .to_string())
    }

    // ── DCAP quote of this enclave's ECDH identity ──────────────

    /// `POST /v1/pool/attestation-quote` with `{purpose: "ecdh_identity", shard_id, group_id}` —
    /// the legacy identity quote WITHOUT a verifier nonce (lowercase hex, no `0x`). Only an enclave
    /// that predates the challenge-response mesh attestation makes it; a current enclave answers 410,
    /// returned here as `Ok(None)` so the announcer can still advertise its pubkey.
    pub async fn attestation_quote_ecdh_identity(
        &self,
        shard_id: u32,
        group_id_hex: &str,
    ) -> Result<Option<String>> {
        let body = serde_json::json!({
            "purpose": "ecdh_identity",
            "shard_id": shard_id,
            "group_id": group_id_hex,
        });
        let url = format!("{}{}", self.base_url, "/pool/attestation-quote");
        let resp = self.client.post(&url).json(&body).send().await?;
        if resp.status().as_u16() == 410 {
            return Ok(None);
        }
        let v: Value = resp.error_for_status()?.json().await?;
        Ok(Some(
            v["quote_hex"]
                .as_str()
                .context("pool/attestation-quote: missing quote_hex field")?
                .trim_start_matches("0x")
                .to_lowercase(),
        ))
    }

    /// `POST /v1/pool/attestation-quote` with `{purpose: "ecdh_identity_nonce", shard_id, group_id,
    /// nonce}` — this enclave's ECDH identity bound to `(shard_id, group_id)` AND to a verifier's
    /// 32-byte challenge `nonce` (hex). The enclave computes `report_data` itself.
    pub async fn attestation_quote_mesh_nonce(
        &self,
        shard_id: u32,
        group_id_hex: &str,
        nonce_hex: &str,
    ) -> Result<String> {
        let v = self
            .post(
                "/pool/attestation-quote",
                serde_json::json!({
                    "purpose": "ecdh_identity_nonce",
                    "shard_id": shard_id,
                    "group_id": group_id_hex,
                    "nonce": nonce_hex,
                }),
            )
            .await?;
        Ok(v["quote_hex"]
            .as_str()
            .context("pool/attestation-quote: missing quote_hex field")?
            .trim_start_matches("0x")
            .to_lowercase())
    }

    /// `POST /v1/pool/attest/mesh-challenge` — the local enclave opens a single-use challenge for
    /// `(shard_id, group_id, peer_pubkey)` and returns its 32-byte nonce (hex, no `0x`).
    /// `Ok(None)` on 404: the enclave predates challenge-response attestation.
    pub async fn attest_mesh_challenge(
        &self,
        peer_pubkey_hex: &str,
        shard_id: u32,
        group_id_hex: &str,
        now_ts: u64,
    ) -> Result<Option<String>> {
        let body = serde_json::json!({
            "peer_pubkey": peer_pubkey_hex,
            "shard_id": shard_id,
            "group_id": group_id_hex,
            "now_ts": now_ts,
        });
        let url = format!("{}{}", self.base_url, "/pool/attest/mesh-challenge");
        let resp = self.client.post(&url).json(&body).send().await?;
        if resp.status().as_u16() == 404 {
            return Ok(None);
        }
        let v: Value = resp.error_for_status()?.json().await?;
        Ok(Some(
            v["nonce"]
                .as_str()
                .context("pool/attest/mesh-challenge: missing nonce field")?
                .trim_start_matches("0x")
                .to_lowercase(),
        ))
    }

    // ── Signer-set member attestation ───────────────────────────

    /// `POST /v1/pool/attest/member-challenge` — the local enclave opens a single-use challenge for
    /// `(escrow, account_id)` (20-byte hex each) and returns its 32-byte nonce (hex, no `0x`).
    /// `Ok(None)` on 404: the enclave does not record attested members.
    pub async fn attest_member_challenge(
        &self,
        escrow_hex: &str,
        account_id_hex: &str,
    ) -> Result<Option<String>> {
        let body = serde_json::json!({
            "escrow_account_id": escrow_hex,
            "account_id": account_id_hex,
        });
        let url = format!("{}{}", self.base_url, "/pool/attest/member-challenge");
        let resp = self.client.post(&url).json(&body).send().await?;
        if resp.status().as_u16() == 404 {
            return Ok(None);
        }
        let v: Value = resp.error_for_status()?.json().await?;
        Ok(Some(
            v["nonce"]
                .as_str()
                .context("pool/attest/member-challenge: missing nonce field")?
                .trim_start_matches("0x")
                .to_lowercase(),
        ))
    }

    /// `POST /v1/pool/attestation-quote` with `{purpose: "member_id_nonce", shard_id, group_id,
    /// nonce, address}` — this enclave states that it holds the key of the pool account whose pool
    /// address is `pool_address_hex` (20-byte hex). The enclave derives the AccountID from that
    /// account's own key and computes `report_data` itself; the host only names the account.
    pub async fn attestation_quote_member_nonce(
        &self,
        shard_id: u32,
        group_id_hex: &str,
        nonce_hex: &str,
        pool_address_hex: &str,
    ) -> Result<String> {
        let v = self
            .post(
                "/pool/attestation-quote",
                serde_json::json!({
                    "purpose": "member_id_nonce",
                    "shard_id": shard_id,
                    "group_id": group_id_hex,
                    "nonce": nonce_hex,
                    "address": pool_address_hex,
                }),
            )
            .await?;
        Ok(v["quote_hex"]
            .as_str()
            .context("pool/attestation-quote: missing quote_hex field")?
            .trim_start_matches("0x")
            .to_lowercase())
    }

    /// `POST /v1/pool/attest/verify-member-quote` — the local enclave verifies a member-id quote
    /// against the challenge it issued and, on success, records `(escrow, account_id)` as an
    /// attested member. Returns the verified MRENCLAVE; `Ok(None)` on a 403 refusal. `now_ts` is
    /// only the date the DCAP collateral is checked at.
    #[allow(clippy::too_many_arguments)]
    pub async fn attest_verify_member_quote(
        &self,
        quote_hex: &str,
        peer_pubkey_hex: &str,
        shard_id: u32,
        group_id_hex: &str,
        escrow_hex: &str,
        account_id_hex: &str,
        now_ts: u64,
        challenge_nonce_hex: &str,
    ) -> Result<Option<String>> {
        let body = serde_json::json!({
            "quote": quote_hex,
            "ecdh_pubkey": peer_pubkey_hex,
            "shard_id": shard_id,
            "group_id": group_id_hex,
            "escrow_account_id": escrow_hex,
            "account_id": account_id_hex,
            "now_ts": now_ts,
            "challenge_nonce": challenge_nonce_hex,
        });
        let url = format!("{}{}", self.base_url, "/pool/attest/verify-member-quote");
        let resp = self.client.post(&url).json(&body).send().await?;
        if resp.status().as_u16() == 403 {
            return Ok(None);
        }
        let v: Value = resp.error_for_status()?.json().await?;
        Ok(v["verified_mrenclave"]
            .as_str()
            .map(|s| s.trim_start_matches("0x").to_lowercase()))
    }

    /// `POST /v1/pool/attest/member-lookup` — read-only: does the local enclave hold a live
    /// attested-member record for `(escrow, account_id)`?
    pub async fn attest_member_lookup(
        &self,
        escrow_hex: &str,
        account_id_hex: &str,
    ) -> Result<MemberLookup> {
        let body = serde_json::json!({
            "escrow_account_id": escrow_hex,
            "account_id": account_id_hex,
        });
        let url = format!("{}{}", self.base_url, "/pool/attest/member-lookup");
        let resp = self.client.post(&url).json(&body).send().await?;
        if resp.status().as_u16() == 404 {
            return Ok(MemberLookup::Unsupported);
        }
        let v: Value = resp.error_for_status()?.json().await?;
        Ok(parse_member_lookup(&v))
    }

    // ── Peer attestation ────────────────────────────────────────

    /// `POST /v1/pool/attest/verify-peer-quote` — verifies `quote` binds to
    /// `peer_pubkey`+`shard_id`+`group_id`, writes to the enclave's attest
    /// cache. Returns the verified peer MRENCLAVE on success.
    /// Returns `Ok(None)` on 403 refusal.
    /// `expiration_check_date` defaults to `now_ts`, `qve_isvsvn_threshold` to
    /// `0` server-side — not exposed here to keep the call site readable.
    /// `challenge_nonce_hex`: the nonce this node's enclave issued for the peer
    /// (`attest_mesh_challenge`); a current enclave requires it, `None` is only for
    /// an enclave that predates challenge-response attestation.
    pub async fn attest_verify_peer_quote(
        &self,
        quote_hex: &str,
        peer_pubkey_hex: &str,
        shard_id: u32,
        group_id_hex: &str,
        now_ts: u64,
        challenge_nonce_hex: Option<&str>,
    ) -> Result<Option<String>> {
        let mut body = serde_json::json!({
            "quote": quote_hex,
            "peer_pubkey": peer_pubkey_hex,
            "shard_id": shard_id,
            "group_id": group_id_hex,
            "now_ts": now_ts,
        });
        if let Some(n) = challenge_nonce_hex {
            body["challenge_nonce"] = serde_json::Value::String(n.to_string());
        }
        let url = format!("{}{}", self.base_url, "/pool/attest/verify-peer-quote");
        let resp = self.client.post(&url).json(&body).send().await?;
        if resp.status().as_u16() == 403 {
            return Ok(None);
        }
        let v: Value = resp.error_for_status()?.json().await?;
        Ok(v["verified_mrenclave"]
            .as_str()
            .map(|s| s.trim_start_matches("0x").to_string()))
    }

    /// `POST /v1/pool/attest/peer-lookup` — read-only cache probe.
    /// Returns `Ok(None)` on 404 (miss/expired).
    pub async fn attest_peer_lookup(
        &self,
        peer_pubkey_hex: &str,
        shard_id: u32,
        group_id_hex: &str,
        now_ts: u64,
    ) -> Result<Option<String>> {
        let body = serde_json::json!({
            "peer_pubkey": peer_pubkey_hex,
            "shard_id": shard_id,
            "group_id": group_id_hex,
            "now_ts": now_ts,
        });
        let url = format!("{}{}", self.base_url, "/pool/attest/peer-lookup");
        let resp = self.client.post(&url).json(&body).send().await?;
        if resp.status().as_u16() == 404 {
            return Ok(None);
        }
        let v: Value = resp.error_for_status()?.json().await?;
        Ok(v["verified_mrenclave"]
            .as_str()
            .map(|s| s.trim_start_matches("0x").to_string()))
    }

    // ── v2 FROST share transport ────────────────────────────────

    /// `POST /v1/pool/frost/share-export-v2` — peer MUST already be in attest
    /// cache (call `attest_verify_peer_quote` first). Returns sealed envelope.
    /// Returns `Ok(None)` on 403 refusal.
    pub async fn frost_share_export_v2(
        &self,
        signer_id: u32,
        peer_pubkey_hex: &str,
        shard_id: u32,
        group_id_hex: &str,
        now_ts: u64,
    ) -> Result<Option<ShareEnvelopeV2>> {
        let body = serde_json::json!({
            "signer_id": signer_id,
            "peer_pubkey": peer_pubkey_hex,
            "shard_id": shard_id,
            "group_id": group_id_hex,
            "now_ts": now_ts,
        });
        let url = format!("{}{}", self.base_url, "/pool/frost/share-export-v2");
        let resp = self.client.post(&url).json(&body).send().await?;
        if resp.status().as_u16() == 403 {
            return Ok(None);
        }
        let v: Value = resp.error_for_status()?.json().await?;
        let env = v["envelope"].clone();
        let parsed: ShareEnvelopeV2 =
            serde_json::from_value(env).context("failed to parse share envelope")?;
        Ok(Some(parsed))
    }

    /// `POST /v1/pool/frost/share-import-v2` — sender MUST already be in
    /// attest cache. Returns `false` on 403 refusal, `true` on success.
    pub async fn frost_share_import_v2(
        &self,
        envelope: &ShareEnvelopeV2,
        shard_id: u32,
        group_id_hex: &str,
        signer_id: u32,
        now_ts: u64,
    ) -> Result<bool> {
        // The enclave's import-v2 REST handler expects threshold,
        // n_participants, and sender_pubkey at the **top level** (it does
        // not look inside `envelope` for them). Lift them out so the
        // body matches the handler contract — see
        // server/api/v1/pool_handler.cpp::handleFrostShareImportV2.
        let body = serde_json::json!({
            "envelope": {
                "ceremony_nonce": envelope.ceremony_nonce,
                "iv": envelope.iv,
                "ct": envelope.ct,
                "tag": envelope.tag,
                "keygen_cache": envelope.keygen_cache,
            },
            "shard_id": shard_id,
            "group_id": group_id_hex,
            "signer_id": signer_id,
            "now_ts": now_ts,
            "threshold": envelope.threshold,
            "n_participants": envelope.n_participants,
            "sender_pubkey": envelope.sender_pubkey,
        });
        let url = format!("{}{}", self.base_url, "/pool/frost/share-import-v2");
        let resp = self.client.post(&url).json(&body).send().await?;
        if resp.status().as_u16() == 403 {
            return Ok(false);
        }
        resp.error_for_status()?;
        Ok(true)
    }

    // ── DKG ceremony (Phase 2.1c-D) ─────────────────────────────

    /// `POST /v1/pool/dkg/round1-generate` — generate this node's
    /// VSS commitment polynomial for DKG round 1. Returns the
    /// hex-encoded commitment (threshold * 33 bytes of compressed
    /// pubkeys, no `0x` prefix).
    pub async fn dkg_round1_generate(
        &self,
        my_participant_id: u32,
        threshold: u32,
        n_participants: u32,
    ) -> Result<String> {
        let v = self
            .post(
                "/pool/dkg/round1-generate",
                serde_json::json!({
                    "my_participant_id": my_participant_id,
                    "threshold": threshold,
                    "n_participants": n_participants,
                }),
            )
            .await?;
        let vss = v["vss_commitment"]
            .as_str()
            .context("pool/dkg/round1-generate: missing vss_commitment field")?
            .strip_prefix("0x")
            .unwrap_or_else(|| v["vss_commitment"].as_str().unwrap_or(""))
            .to_string();
        Ok(vss)
    }

    /// `POST /v1/pool/dkg/round1-export-share-v2` — ECDH-over-DCAP
    /// wrapped DKG round-1 share for `target_participant_id`. The
    /// caller must have populated `peer_attest_cache` for
    /// `(shard_id, group_id, peer_pubkey_hex)` first (typically via
    /// the periodic peer-quote announcer plus the inbound verifier).
    pub async fn dkg_round1_export_share_v2(
        &self,
        target_participant_id: u32,
        peer_pubkey_hex: &str,
        shard_id: u32,
        group_id_hex: &str,
        now_ts: u64,
    ) -> Result<DkgShareEnvelope> {
        let v = self
            .post(
                "/pool/dkg/round1-export-share-v2",
                serde_json::json!({
                    "target_participant_id": target_participant_id,
                    "peer_pubkey": peer_pubkey_hex,
                    "shard_id": shard_id,
                    "group_id": group_id_hex,
                    "now_ts": now_ts,
                }),
            )
            .await?;
        let env = v["envelope"].clone();
        serde_json::from_value(env).context("failed to parse DKG share envelope")
    }

    /// `POST /v1/pool/dkg/round2-import-share-v2` — decrypt envelope,
    /// verify share against `vss_commitment`, install into
    /// `dkg_session.imported_share_bytes[from_participant_id]`. The
    /// `vss_commitment` is the public output of the sender's
    /// `dkg_round1_generate` call.
    #[allow(clippy::too_many_arguments)]
    pub async fn dkg_round2_import_share_v2(
        &self,
        from_participant_id: u32,
        sender_pubkey_hex: &str,
        shard_id: u32,
        group_id_hex: &str,
        now_ts: u64,
        envelope: &DkgShareEnvelope,
        vss_commitment_hex: &str,
    ) -> Result<()> {
        let _ = self
            .post(
                "/pool/dkg/round2-import-share-v2",
                serde_json::json!({
                    "from_participant_id": from_participant_id,
                    "sender_pubkey": sender_pubkey_hex,
                    "shard_id": shard_id,
                    "group_id": group_id_hex,
                    "now_ts": now_ts,
                    "envelope": {
                        "ceremony_nonce": envelope.ceremony_nonce,
                        "iv": envelope.iv,
                        "ct": envelope.ct,
                        "tag": envelope.tag,
                    },
                    "vss_commitment": vss_commitment_hex,
                }),
            )
            .await?;
        Ok(())
    }

    /// `POST /v1/pool/dkg/finalize` — aggregate received shares + own
    /// share, emit the BIP340 group public key (32 bytes, x-only).
    pub async fn dkg_finalize(&self) -> Result<String> {
        let v = self
            .post("/pool/dkg/finalize", serde_json::json!({}))
            .await?;
        let pk = v["group_pubkey"]
            .as_str()
            .context("pool/dkg/finalize: missing group_pubkey field")?
            .strip_prefix("0x")
            .unwrap_or_else(|| v["group_pubkey"].as_str().unwrap_or(""))
            .to_string();
        Ok(pk)
    }

    // ── Internal ────────────────────────────────────────────────

    async fn post(&self, path: &str, body: Value) -> Result<Value> {
        let url = format!("{}{}", self.base_url, path);
        let resp: Value = self
            .client
            .post(&url)
            .json(&body)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok(resp)
    }

    async fn get(&self, path: &str) -> Result<Value> {
        let url = format!("{}{}", self.base_url, path);
        let resp: Value = self
            .client
            .get(&url)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok(resp)
    }
}

#[cfg(test)]
mod tests {
    //! Wire-shape unit tests for `PoolPathAClient`. Spins up an axum
    //! mock that mirrors the enclave-server's REST handlers (same
    //! method, path, required body fields, response shape) and
    //! exercises each client method against it. This is the
    //! same-language Rust mock referenced by SECURITY-REAUDIT-4-FIXPLAN
    //! Appendix C §1.2 — it kills the cross-language drift gap that
    //! produced APP-WIRE-1 (orchestrator's `frost_share_import_v2`
    //! body did not match the enclave handler's required fields).
    //!
    //! The mock asserts on body shape inline: any future client-side
    //! drift breaks compilation or fails an assertion at test time.
    use super::*;
    use axum::{
        extract::{Json as AxumJson, Query},
        routing::{get, post},
        Router,
    };
    use serde_json::json;
    use std::collections::HashMap;
    use std::net::SocketAddr;

    async fn spawn_mock() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let app = Router::new()
            .route("/v1/pool/ecdh/pubkey", get(mock_ecdh_pubkey))
            .route("/v1/pool/ecdh/report-data", post(mock_ecdh_report_data))
            .route("/v1/pool/attestation-quote", post(mock_attestation_quote))
            .route(
                "/v1/pool/attest/verify-peer-quote",
                post(mock_attest_verify_peer_quote),
            )
            .route("/v1/pool/attest/peer-lookup", post(mock_attest_peer_lookup))
            .route(
                "/v1/pool/attest/mesh-challenge",
                post(mock_attest_mesh_challenge),
            )
            .route(
                "/v1/pool/attest/member-challenge",
                post(mock_attest_member_challenge),
            )
            .route(
                "/v1/pool/attest/verify-member-quote",
                post(mock_attest_verify_member_quote),
            )
            .route(
                "/v1/pool/attest/member-lookup",
                post(mock_attest_member_lookup),
            )
            .route(
                "/v1/pool/frost/share-export-v2",
                post(mock_frost_share_export_v2),
            )
            .route(
                "/v1/pool/frost/share-import-v2",
                post(mock_frost_share_import_v2),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (addr, handle)
    }

    async fn mock_ecdh_pubkey() -> AxumJson<Value> {
        // 33 bytes compressed secp256k1 = 66 hex chars (without 0x).
        // Construct as "02" prefix + 32 bytes of payload.
        AxumJson(json!({
            "status": "success",
            "pubkey": "0x02".to_string() + &"aa".repeat(32),
        }))
    }

    async fn mock_ecdh_report_data(AxumJson(body): AxumJson<Value>) -> AxumJson<Value> {
        // Wire contract: shard_id (uint), group_id (32-byte hex string).
        assert!(body.get("shard_id").is_some());
        assert!(body.get("group_id").and_then(|v| v.as_str()).is_some());
        AxumJson(json!({
            "status": "success",
            "report_data": "0x".to_string() + &"11".repeat(64),
        }))
    }

    async fn mock_attestation_quote(AxumJson(body): AxumJson<Value>) -> AxumJson<Value> {
        // Wire contract: an identity quote names its purpose and binding, and carries no report bytes.
        let purpose = body.get("purpose").and_then(|v| v.as_str());
        assert!(matches!(
            purpose,
            Some("ecdh_identity") | Some("ecdh_identity_nonce") | Some("member_id_nonce")
        ));
        assert!(body.get("shard_id").and_then(|v| v.as_u64()).is_some());
        assert!(body.get("group_id").and_then(|v| v.as_str()).is_some());
        assert!(body.get("user_data").is_none());
        let fill = if purpose == Some("member_id_nonce") {
            assert_eq!(
                body.get("nonce").and_then(|v| v.as_str()).map(str::len),
                Some(64)
            );
            assert_eq!(
                body.get("address").and_then(|v| v.as_str()).map(str::len),
                Some(40),
                "the pool address, 20-byte hex"
            );
            "24"
        } else if purpose == Some("ecdh_identity_nonce") {
            assert!(body.get("address").is_none());
            assert_eq!(
                body.get("nonce").and_then(|v| v.as_str()).map(str::len),
                Some(64)
            );
            "23"
        } else {
            assert!(body.get("nonce").is_none());
            "22"
        };
        AxumJson(json!({
            "status": "success",
            "quote_hex": "0x".to_string() + &fill.repeat(64),
        }))
    }

    async fn mock_attest_mesh_challenge(AxumJson(body): AxumJson<Value>) -> AxumJson<Value> {
        for f in ["peer_pubkey", "shard_id", "group_id", "now_ts"] {
            assert!(body.get(f).is_some(), "missing required field: {f}");
        }
        AxumJson(json!({ "status": "success", "nonce": "0x".to_string() + &"6e".repeat(32) }))
    }

    /// The enclave's member-challenge and member-lookup handlers read exactly these two fields.
    fn assert_member_key_body(body: &Value) {
        let mut keys: Vec<&str> = body
            .as_object()
            .expect("json object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, ["account_id", "escrow_account_id"], "{body}");
    }

    async fn mock_attest_member_challenge(AxumJson(body): AxumJson<Value>) -> AxumJson<Value> {
        assert_member_key_body(&body);
        AxumJson(json!({ "status": "success", "nonce": "0x".to_string() + &"6f".repeat(32) }))
    }

    async fn mock_attest_verify_member_quote(AxumJson(body): AxumJson<Value>) -> AxumJson<Value> {
        // Wire contract of the enclave handler: every field required, by these names.
        for f in [
            "quote",
            "ecdh_pubkey",
            "shard_id",
            "group_id",
            "escrow_account_id",
            "account_id",
            "now_ts",
            "challenge_nonce",
        ] {
            assert!(body.get(f).is_some(), "missing required field: {f}");
        }
        AxumJson(json!({
            "status": "success",
            "verified_mrenclave": "0x".to_string() + &"3A".repeat(32),
        }))
    }

    async fn mock_attest_member_lookup(AxumJson(body): AxumJson<Value>) -> AxumJson<Value> {
        assert_member_key_body(&body);
        if body["account_id"].as_str() == Some(&"01".repeat(20)) {
            AxumJson(json!({
                "status": "success", "attested": true,
                "mrenclave": "3a".repeat(32), "ecdh_pubkey": "02".to_string() + &"aa".repeat(32),
                "attested_clock": 7,
            }))
        } else {
            AxumJson(json!({ "status": "success", "attested": false, "rc": -472 }))
        }
    }

    async fn mock_attest_verify_peer_quote(AxumJson(body): AxumJson<Value>) -> AxumJson<Value> {
        // Wire contract: every required field present.
        for f in [
            "quote",
            "peer_pubkey",
            "shard_id",
            "group_id",
            "now_ts",
            "challenge_nonce",
        ] {
            assert!(body.get(f).is_some(), "missing required field: {f}");
        }
        AxumJson(json!({
            "status": "success",
            "verified_mrenclave": "0x".to_string() + &"33".repeat(32),
        }))
    }

    async fn mock_attest_peer_lookup(AxumJson(body): AxumJson<Value>) -> AxumJson<Value> {
        for f in ["peer_pubkey", "shard_id", "group_id", "now_ts"] {
            assert!(body.get(f).is_some(), "missing required field: {f}");
        }
        AxumJson(json!({
            "status": "success",
            "verified_mrenclave": "0x".to_string() + &"44".repeat(32),
        }))
    }

    async fn mock_frost_share_export_v2(AxumJson(body): AxumJson<Value>) -> AxumJson<Value> {
        for f in ["signer_id", "peer_pubkey", "shard_id", "group_id", "now_ts"] {
            assert!(body.get(f).is_some(), "missing required field: {f}");
        }
        AxumJson(json!({
            "status": "success",
            "envelope": {
                "ceremony_nonce": "0x".to_string() + &"55".repeat(32),
                "iv":             "0x".to_string() + &"66".repeat(12),
                "ct":             "0x".to_string() + &"77".repeat(32),
                "tag":            "0x".to_string() + &"88".repeat(16),
                "sender_pubkey":  "0x".to_string() + &"99".repeat(33),
                "keygen_cache":   "0x".to_string() + &"aa".repeat(101),
                "threshold":      2,
                "n_participants": 3,
            }
        }))
    }

    /// APP-WIRE-1 lock: assert the body is in the *new* (lifted)
    /// shape — threshold / n_participants / sender_pubkey at the
    /// top level, not inside `envelope`. The enclave handler reads
    /// them only at the top level; if a future change buries them
    /// back inside `envelope` this test fails immediately.
    async fn mock_frost_share_import_v2(
        Query(_q): Query<HashMap<String, String>>,
        AxumJson(body): AxumJson<Value>,
    ) -> AxumJson<Value> {
        for f in [
            "envelope",
            "shard_id",
            "group_id",
            "signer_id",
            "now_ts",
            "threshold",
            "n_participants",
            "sender_pubkey",
        ] {
            assert!(
                body.get(f).is_some(),
                "missing required top-level field: {f} (APP-WIRE-1 regression?)"
            );
        }
        // Envelope must NOT carry the lifted fields at top level
        // (that's where the enclave handler refuses to look). The
        // shape we ship is "envelope = { ceremony_nonce, iv, ct,
        // tag, keygen_cache }" — five fields, no more.
        let env = body.get("envelope").unwrap();
        for f in ["ceremony_nonce", "iv", "ct", "tag", "keygen_cache"] {
            assert!(env.get(f).is_some(), "envelope missing nested field: {f}");
        }
        AxumJson(json!({"status": "success"}))
    }

    #[tokio::test]
    async fn ecdh_pubkey_strips_0x_prefix() {
        let (addr, _h) = spawn_mock().await;
        let c = PoolPathAClient::new(&format!("http://{addr}/v1")).unwrap();
        let pk = c.ecdh_pubkey().await.unwrap();
        assert!(!pk.starts_with("0x"));
        assert_eq!(pk.len(), 66, "33 bytes hex"); // 02 + 32 zero bytes
    }

    #[tokio::test]
    async fn ecdh_report_data_round_trip() {
        let (addr, _h) = spawn_mock().await;
        let c = PoolPathAClient::new(&format!("http://{addr}/v1")).unwrap();
        let rd = c.ecdh_report_data(0, &"a".repeat(64)).await.unwrap();
        assert_eq!(rd.len(), 128, "64 bytes hex");
    }

    #[tokio::test]
    async fn attestation_quote_ecdh_identity_round_trip() {
        let (addr, _h) = spawn_mock().await;
        let c = PoolPathAClient::new(&format!("http://{addr}/v1")).unwrap();
        let q = c
            .attestation_quote_ecdh_identity(0, &"a".repeat(64))
            .await
            .unwrap();
        assert_eq!(
            q.as_deref(),
            Some("22".repeat(64).as_str()),
            "lowercase hex, no 0x"
        );
    }

    #[tokio::test]
    async fn attestation_quote_mesh_nonce_round_trip() {
        let (addr, _h) = spawn_mock().await;
        let c = PoolPathAClient::new(&format!("http://{addr}/v1")).unwrap();
        let q = c
            .attestation_quote_mesh_nonce(3, &"a".repeat(64), &"5e".repeat(32))
            .await
            .unwrap();
        assert_eq!(q, "23".repeat(64));
    }

    #[tokio::test]
    async fn member_attestation_calls_round_trip() {
        let (addr, _h) = spawn_mock().await;
        let c = PoolPathAClient::new(&format!("http://{addr}/v1")).unwrap();
        let escrow = "e0".repeat(20);
        let n = c
            .attest_member_challenge(&escrow, &"01".repeat(20))
            .await
            .unwrap();
        assert_eq!(n.as_deref(), Some("6f".repeat(32).as_str()));
        let q = c
            .attestation_quote_member_nonce(0, &"a".repeat(64), &"6f".repeat(32), &"0b".repeat(20))
            .await
            .unwrap();
        assert_eq!(q, "24".repeat(64));
        let mre = c
            .attest_verify_member_quote(
                &q,
                &("02".to_string() + &"aa".repeat(32)),
                0,
                &"a".repeat(64),
                &escrow,
                &"01".repeat(20),
                5,
                &"6f".repeat(32),
            )
            .await
            .unwrap();
        assert_eq!(
            mre.as_deref(),
            Some("3a".repeat(32).as_str()),
            "lowercase, no 0x"
        );
        assert_eq!(
            c.attest_member_lookup(&escrow, &"01".repeat(20))
                .await
                .unwrap(),
            MemberLookup::Attested {
                mrenclave: "3a".repeat(32)
            }
        );
        assert_eq!(
            c.attest_member_lookup(&escrow, &"02".repeat(20))
                .await
                .unwrap(),
            MemberLookup::NotAttested { rc: -472 }
        );
    }

    #[tokio::test]
    async fn member_routes_absent_on_an_older_enclave() {
        // An enclave without the member routes answers 404: challenge -> None, lookup ->
        // Unsupported, never an error; a 403 refusal of a quote -> None.
        let app = Router::new()
            .route(
                "/v1/pool/attest/verify-member-quote",
                post(|| async { (axum::http::StatusCode::FORBIDDEN, "refused") }),
            )
            .fallback(|| async { (axum::http::StatusCode::NOT_FOUND, "Not found") });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _h = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let c = PoolPathAClient::new(&format!("http://{addr}/v1")).unwrap();
        let e = "e0".repeat(20);
        let a = "01".repeat(20);
        assert_eq!(c.attest_member_challenge(&e, &a).await.unwrap(), None);
        assert_eq!(
            c.attest_member_lookup(&e, &a).await.unwrap(),
            MemberLookup::Unsupported
        );
        assert_eq!(
            c.attest_verify_member_quote("aa", "02", 0, "g", &e, &a, 1, "n")
                .await
                .unwrap(),
            None
        );
    }

    #[test]
    fn member_lookup_parse() {
        assert_eq!(
            parse_member_lookup(&json!({"attested": true, "mrenclave": "0xAB"})),
            MemberLookup::Attested {
                mrenclave: "ab".into()
            }
        );
        assert_eq!(
            parse_member_lookup(&json!({"attested": false, "rc": -473})),
            MemberLookup::NotAttested { rc: -473 }
        );
        assert_eq!(
            parse_member_lookup(&json!({"status": "success"})),
            MemberLookup::NotAttested { rc: 0 }
        );
    }

    #[tokio::test]
    async fn retired_identity_quote_is_none_not_error() {
        // A current enclave answers 410 for the nonce-less identity quote.
        let app = Router::new().route(
            "/v1/pool/attestation-quote",
            post(|| async { (axum::http::StatusCode::GONE, "retired") }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _h = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let c = PoolPathAClient::new(&format!("http://{addr}/v1")).unwrap();
        assert_eq!(
            c.attestation_quote_ecdh_identity(0, &"a".repeat(64))
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn mesh_challenge_round_trip_and_absent_route() {
        let (addr, _h) = spawn_mock().await;
        let c = PoolPathAClient::new(&format!("http://{addr}/v1")).unwrap();
        let n = c
            .attest_mesh_challenge("02aa", 0, &"b".repeat(64), 1234567890)
            .await
            .unwrap();
        assert_eq!(n.as_deref(), Some("6e".repeat(32).as_str()));
        // An enclave that predates the route answers 404 → None (legacy path), not an error.
        let app = Router::new();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener.local_addr().unwrap();
        let _h2 = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let c2 = PoolPathAClient::new(&format!("http://{addr2}/v1")).unwrap();
        assert_eq!(
            c2.attest_mesh_challenge("02aa", 0, &"b".repeat(64), 1)
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn attest_verify_peer_quote_round_trip() {
        let (addr, _h) = spawn_mock().await;
        let c = PoolPathAClient::new(&format!("http://{addr}/v1")).unwrap();
        let mre = c
            .attest_verify_peer_quote(
                "0xdeadbeef",
                "0x02aa",
                0,
                &"b".repeat(64),
                1234567890,
                Some(&"6e".repeat(32)),
            )
            .await
            .unwrap();
        assert!(mre.is_some());
        assert_eq!(mre.unwrap().len(), 64); // 32 bytes hex
    }

    #[tokio::test]
    async fn attest_peer_lookup_round_trip() {
        let (addr, _h) = spawn_mock().await;
        let c = PoolPathAClient::new(&format!("http://{addr}/v1")).unwrap();
        let mre = c
            .attest_peer_lookup("0x02aa", 0, &"c".repeat(64), 1234567890)
            .await
            .unwrap();
        assert!(mre.is_some());
    }

    #[tokio::test]
    async fn frost_share_export_v2_round_trip() {
        let (addr, _h) = spawn_mock().await;
        let c = PoolPathAClient::new(&format!("http://{addr}/v1")).unwrap();
        let env = c
            .frost_share_export_v2(1, "0x02aa", 0, &"d".repeat(64), 1234567890)
            .await
            .unwrap();
        let env = env.expect("export-v2 must return envelope on success");
        assert_eq!(env.threshold, 2);
        assert_eq!(env.n_participants, 3);
    }

    /// APP-WIRE-1 regression test: the import-v2 body must carry
    /// threshold / n_participants / sender_pubkey at top level. The
    /// mock asserts this; if the client reverts to nesting them, the
    /// mock's assert! fires and the test fails.
    #[tokio::test]
    async fn frost_share_import_v2_wire_shape_locked() {
        let (addr, _h) = spawn_mock().await;
        let c = PoolPathAClient::new(&format!("http://{addr}/v1")).unwrap();
        let envelope = ShareEnvelopeV2 {
            ceremony_nonce: "0x".to_string() + &"55".repeat(32),
            iv: "0x".to_string() + &"66".repeat(12),
            ct: "0x".to_string() + &"77".repeat(32),
            tag: "0x".to_string() + &"88".repeat(16),
            sender_pubkey: "0x".to_string() + &"99".repeat(33),
            keygen_cache: "0x".to_string() + &"aa".repeat(101),
            threshold: 2,
            n_participants: 3,
        };
        let ok = c
            .frost_share_import_v2(&envelope, 0, &"e".repeat(64), 1, 1234567890)
            .await
            .unwrap();
        assert!(ok, "import-v2 should succeed under matching wire");
    }
}
