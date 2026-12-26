//! Perp DEX Orchestrator — main entry point.
//!
//! Two concurrent tasks:
//!   1. API server (axum) — accepts orders from users
//!   2. Background loop — price feeds, deposit monitoring, liquidations, funding

mod admin_listen;
mod api;
mod attested_clock;
mod auth;
mod balance_pages; // the enclave balance route, read page by page (positions_offset / positions_next)
mod bind_auth; // REQ-20: the binder's PERP_BIND_AUTH_v1 statement (deposit binding)
mod bootstrap_http;
mod bootstrap_join;
mod cli_tools;
mod commitment;
mod db;
mod deposit_spv; // #131 P3 — assemble SPV deposit proofs for the enclave
mod dkg_coordinate;
mod election;
mod enclave_ready;
mod enclave_store_codes; // the enclave's incremental sealed-state store codes (-230..-241)
mod escrow_posture;
mod gov_authority; // governance ROLE keys + threshold of distinct roles (2-of-3 design)
mod http_helpers;
mod join_ticket;
mod leader_gate; // O-H3 — validator leader-gate provenance decision (extracted + unit-tested)
mod log_allowlist; // upgrade tooling: the E9 allowlist proposal (build the descriptor fields; propose with the offline signature)
mod log_api; // 10d-1c: the order API in log mode (owner-signed orders to the producer; legacy unreachable)
mod log_client; // client for the enclave's replicated-log routes
mod log_cut; // upgrade tooling: the consistent-cut preflight and the allowlist read-back over the members' status
mod log_deposit; // E4: SPV deposit proofs pooled for the replicated log's producer
mod log_election; // 10d-1b: Raft-style host terms for the log leader (liveness only; the enclave fences by term)
mod log_entry; // canonical encoding of the trading entries (PLACE/CANCEL with inline owner authority, FILL)
mod log_follower; // applies the replicated log in seq order; persists before APPLIED; alarms and halts
mod log_genesis; // inc 11 / 10d-1 S2: the genesis descriptor, its owner signature, and seeding one node
mod log_node; // runs the log on a node: startup refusal, watcher, follower loop, status
mod log_producer; // 10d-1c: the leader's batch producer (host matcher; the enclave re-derives it)
mod log_propose; // #225 G5: E8/E9 set-change proposals: framing, the held book, batch placement
mod log_quiesce; // upgrade tooling: pause this node's batch producer (operator-only, reversible, not persisted)
mod log_rejoin; // 10d-1 S0/S1: the start decision and the D11.3 rejoin after every start
mod log_seed_pin; // the log head's mark pin: seeded from the head batch after a load from older state
mod log_store; // durable per-node store of replicated-log records
mod log_sync; // the XRPL sync gate: server_state, peers, validated-ledger age vs the measured close rate
mod log_transport; // replicated-log fetch protocol (bounded) and log channel types
mod log_unl_dials; // #225 E2: the owner-signed change of the log's UNL trust dials (operator route)
mod log_view; // C1: member view reports compared after each seq; odd member, split, leader hold
mod log_wire; // replicated-log transport framing, fetch checks, certificate assembly
mod log_withdraw; // E5/E6: withdrawals in replicated-log mode (reserve, payout, settle pool)
mod log_xfer; // O-c: state transfer between members (wire, codec, sender serve, receiver recover)
mod mark_clamp; // the enclave's bounded mark: read for the market data, warned on when it lags
mod member_attest; // signer-set member attestation: announce / challenge / response over the mesh
mod membership_admin;
mod membership_apply;
mod membership_canonical;
mod membership_coordinator;
mod membership_http;
mod membership_projection;
mod membership_submit;
mod mesh_attest; // peer-mesh attestation freshness: challenge-response bookkeeping
mod mrenclave_governance;
mod node_deploy;
mod operator_roster; // authority model B: per-operator roster gating the admin surface
mod orderbook;
mod p2p;
mod path_a_capacity;
mod path_a_ceremony;
mod path_a_delegation;
mod path_a_http_client;
mod path_a_migrate_admin;
mod path_a_redkg;
mod perp_client;
mod pool_path_a_client;
mod price_feed;
mod price_publisher; // signs price quotes + assembles the enclave's XPQ1 blob
mod quorum_bundle;
mod rate_limit;
mod reserves_baseline; // AC-BASE — one-time custody-baseline ceremony (hash + recovery + bundle)
mod reserves_publisher; // #131 3d — Tier-1 reserves publisher
mod reserves_snapshot; // #131 cross-asset reserves check, versioned snapshot (v3 encoding + recompute)
mod safe_governance; // #131 Safe owner-management calldata + signature ordering
mod safe_projection; // #131 the Safe owner set as a projection of sealed membership
mod session_key_revoke; // rotate a leaked session key out of existence, with a live-key guard
pub mod shard_router;
mod sign_descriptor; // decision (b): operator signs a membership transition descriptor digest
mod signerlist_update;
mod signing_approvals; // local operator approval of peers' delegation / governance / repro signing requests
mod singleton;
mod spv_proof; // AC-BASE-2″ P2-d — XRPL SPV proof builder/fetcher
#[cfg(test)]
mod spv_proof_vector; // the live reserves-path vectors, mirrored from the enclave suite
mod subsystems;
mod trading;
mod tx_shamap; // #131 P3 — rebuild a ledger's tx SHAMap + read inclusion paths off it
#[cfg(test)]
mod tx_shamap_vector; // real ledger 20808565, golden vector for the rebuild
mod types;
mod unl_e2; // the E2 (UNL_POLICY) log entry's auth blob: XCLK proof framing + the enclave's window pre-checks
mod unl_policy; // AC-BASE-2″ §6 — UNL policy ceremony (quorum + freshness anchor)
mod unl_refresh;
mod upgrade_corpus;
mod validator_manifests; // AC-BASE-2″ §6 — feed the enclave's measured-anchor validator root
mod vault_mm;
mod withdraw_auth; // scope C — the account's own authorisation of a withdrawal
mod withdrawal;
mod withdrawal_catchup; // follower reserve — failover caught-up rule
mod withdrawal_historical; // finalize a withdrawal whose ledger is older than the validation buffer
mod withdrawal_reconcile; // GAP B — reserve→finalize/rollback journal + reconcile driver
mod ws;
mod xrpl_monitor;
mod xrpl_signer;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tracing::{debug, error, info, warn};

use crate::api::AppState;
use crate::perp_client::PerpClient;
use crate::trading::TradingEngine;
use crate::types::float_to_fp8_string;
use crate::ws::WsEvent;
use crate::xrpl_monitor::XrplMonitor;

// ── CLI ─────────────────────────────────────────────────────────

#[derive(Parser, Debug)]
#[command(name = "perp-dex-orchestrator", about = "Perp DEX Orchestrator")]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    #[command(flatten)]
    run: RunArgs,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Phase 2.1c-A — generate a new signer identity from this node's
    /// local SGX enclave, fetch the enclave's ECDH identity public
    /// key, and optionally publish the ECDH pubkey on chain via
    /// `AccountSet.Domain` per `docs/multi-operator-architecture.md`
    /// §6.2. Replaces the older `operator-setup` subcommand.
    NodeBootstrap {
        /// Enclave REST API base URL (must be loopback per O-L4)
        #[arg(long, default_value = "https://localhost:9088/v1")]
        enclave_url: String,
        /// Operator name (label for config files)
        #[arg(long)]
        name: String,
        /// Write signer entry JSON to this file
        #[arg(long)]
        output: Option<PathBuf>,
        /// If set, publish the ECDH pubkey on chain via AccountSet.Domain.
        /// Requires --xrpl-url and a funded operator account.
        #[arg(long)]
        publish_domain: bool,
        /// XRPL JSON-RPC URL (required when --publish-domain).
        #[arg(long)]
        xrpl_url: Option<String>,
        /// Optional faucet URL. When set, the operator's account is
        /// faucet-funded before AccountSet.Domain submission. Use on
        /// testnet/devnet; mainnet has no faucet — operators fund their
        /// own accounts and skip this flag.
        #[arg(long)]
        faucet_url: Option<String>,
    },

    /// Configure an XRPL escrow account with a 2-of-N SignerListSet.
    EscrowSetup {
        /// XRPL JSON-RPC URL
        #[arg(long, default_value = "https://s.altnet.rippletest.net:51234")]
        xrpl_url: String,
        /// Path to signers config JSON (must have "signers" array with xrpl_address)
        #[arg(long)]
        signers_config: PathBuf,
        /// XRPL escrow account seed (secret). Deprecated — prefer
        /// --escrow-seed-file because argv is visible to every user
        /// on the host via `ps`. O-L3.
        #[arg(long, conflicts_with = "escrow_seed_file")]
        escrow_seed: Option<String>,
        /// Path to a 0600-mode file containing the escrow seed on its
        /// first line. Preferred over --escrow-seed. O-L3.
        #[arg(long)]
        escrow_seed_file: Option<PathBuf>,
        /// Escrow r-address (optional — skips derivation from seed, needed for Ed25519 sEd seeds)
        #[arg(long)]
        escrow_address: Option<String>,
        /// Disable master key after setting SignerList (irreversible without multisig!)
        #[arg(long)]
        disable_master: bool,
    },

    /// Generate a signed curl command for any API endpoint.
    SignRequest {
        /// XRPL secp256k1 seed (secret). PS-VISIBLE — every local user can read it out of
        /// `ps`. Prefer --seed-file, which is why that option now exists: the admin surface
        /// needs a signed request, and the only way to produce one was to put an operator
        /// seed on a command line, so the Safe-convergence procedure had no path that did
        /// not violate the rule about secrets in argv.
        #[arg(long)]
        seed: Option<String>,
        /// Path to a file containing the seed. Mode 0600 is checked and warned about.
        #[arg(long)]
        seed_file: Option<PathBuf>,
        /// HTTP method (GET, POST, DELETE)
        #[arg(long, default_value = "POST")]
        method: String,
        /// Full URL to sign against
        #[arg(long)]
        url: String,
        /// JSON request body (optional)
        #[arg(long)]
        body: Option<String>,
    },

    /// Submit an authenticated withdrawal request.
    Withdraw {
        /// API server URL
        #[arg(long, default_value = "http://localhost:3000")]
        api: String,
        /// XRPL seed (secret). Prefer --seed-file: argv is visible to every local user.
        #[arg(long)]
        seed: Option<String>,
        /// File holding the XRPL seed (0600)
        #[arg(long)]
        seed_file: Option<std::path::PathBuf>,
        /// The cluster escrow r-address (part of what the account authorises)
        #[arg(long)]
        escrow: String,
        /// XRPL JSON-RPC URL, for the current validated ledger (max_ledger)
        #[arg(long, default_value = "https://s.altnet.rippletest.net:51234")]
        xrpl_url: String,
        /// How many ledgers the authorisation stays valid (max_ledger = validated + this)
        #[arg(long, default_value_t = 60)]
        valid_ledgers: u32,
        /// Override the nonce (default: the cluster's last_withdraw_nonce + 1)
        #[arg(long)]
        nonce: Option<u64>,
        /// Withdrawal amount (FP8 string, e.g. "1.00000000")
        #[arg(long)]
        amount: String,
        /// Destination XRPL r-address
        #[arg(long)]
        destination: String,
        /// XRPL DestinationTag (required for exchange addresses)
        #[arg(long)]
        destination_tag: Option<u32>,
    },

    /// Sign a deposit binding (PERP_BIND_AUTH_v1) for one probe deposit and print the
    /// `/v1/deposit-binding` body. Offline: nothing is sent.
    SignDepositBinding {
        /// XRPL seed (secret). Prefer --seed-file: argv is visible to every local user.
        #[arg(long)]
        seed: Option<String>,
        /// File holding the XRPL seed (0600)
        #[arg(long)]
        seed_file: Option<std::path::PathBuf>,
        /// The cluster escrow r-address (part of what the binder signs)
        #[arg(long)]
        escrow: String,
        /// The probe's sender r-address (default: the key's own address)
        #[arg(long)]
        sender: Option<String>,
        /// The probe's DestinationTag
        #[arg(long)]
        dest_tag: u32,
        /// The probe's tx hash (64 hex chars)
        #[arg(long)]
        probe_tx_hash: String,
        /// Expiry, ripple-epoch seconds (default: now + --valid-secs)
        #[arg(long)]
        expiry: Option<u64>,
        /// Seconds the authorisation stays valid when --expiry is not given
        #[arg(long, default_value_t = 300)]
        valid_secs: u64,
    },

    /// Query account balance with authentication.
    /// Read the price feed's depeg alarm and say plainly whether the non-USD venue has
    /// drifted away from the dollar venues. Read-only; exits non-zero when an alarm is
    /// current or cannot be aged, so a monitor can use it directly.
    PriceHealth {
        /// Enclave REST API base URL (must be loopback)
        #[arg(long, default_value = "https://localhost:9088/v1")]
        enclave_url: String,
    },

    Balance {
        /// API server URL
        #[arg(long, default_value = "http://localhost:3000")]
        api: String,
        /// XRPL seed (secret). Prefer --seed-file: argv is visible to every local user.
        #[arg(long)]
        seed: Option<String>,
        /// File holding the XRPL seed (0600)
        #[arg(long)]
        seed_file: Option<std::path::PathBuf>,
    },

    /// Create a signers_config.json from multiple operator entry files.
    ConfigInit {
        /// Operator entry JSON files (from node-bootstrap --output)
        #[arg(long, required = true, num_args = 1..)]
        entries: Vec<PathBuf>,
        /// XRPL escrow account r-address
        #[arg(long)]
        escrow_address: String,
        /// Multisig quorum (e.g. 2 for 2-of-3)
        #[arg(long, default_value_t = 2)]
        quorum: u32,
        /// Output config file path
        #[arg(long, default_value = "signers_config.json")]
        output: PathBuf,
    },

    /// Add a new operator to an existing signers_config.json.
    OperatorAdd {
        /// Enclave REST API base URL of the new operator
        #[arg(long)]
        enclave_url: String,
        /// Operator name
        #[arg(long)]
        name: String,
        /// Path to existing signers_config.json
        #[arg(long)]
        config: PathBuf,
        /// XRPL JSON-RPC URL (if set, re-submits SignerListSet)
        #[arg(long)]
        xrpl_url: Option<String>,
        /// Escrow seed (deprecated — use --escrow-seed-file). Required
        /// if --xrpl-url is set, to re-submit SignerListSet. O-L3.
        #[arg(long, conflicts_with = "escrow_seed_file")]
        escrow_seed: Option<String>,
        /// Path to a 0600-mode file containing the escrow seed on its
        /// first line. Preferred over --escrow-seed. O-L3.
        #[arg(long)]
        escrow_seed_file: Option<PathBuf>,
    },

    /// Phase 2.1c-C — discover the cluster roster from the on-chain
    /// SignerList plus each signer's `Domain` field (the ECDH pubkey),
    /// then build a local `signers_config.json` with `local_signer`
    /// set to this node's entry. Run by each operator on their own
    /// node after the founder has published the escrow address. Per
    /// `docs/multi-operator-architecture.md` §6.5: the orchestrator
    /// daemon then boots, joins libp2p, and coordinates with peers via
    /// the mesh — direct HTTP-to-peer-enclave is not used.
    /// Publish (or RE-publish) this node's ECDH identity to `AccountSet.Domain`
    /// for an account that ALREADY exists.
    ///
    /// `node-bootstrap --publish-domain` cannot do this — it generates a fresh
    /// keypair first, so it only ever publishes for a brand-new account. That
    /// left the record settable only at birth, with no way to correct it after
    /// an `ecdh/rotate`. Publishes what the enclave holds LIVE and confirms the
    /// record off the ledger before reporting success.
    PublishDomain {
        /// Local enclave REST base (loopback only, O-L4).
        #[arg(long, default_value = "https://localhost:9088/v1")]
        enclave_url: String,
        /// This node's existing entry file (`node-<i>.json` / `beta_entry.json`).
        #[arg(long)]
        node_entry: PathBuf,
        /// XRPL JSON-RPC URL.
        #[arg(long)]
        xrpl_url: String,
        /// Faucet URL, used ONLY if the account does not exist yet. Omit on
        /// mainnet, where operators pre-fund.
        #[arg(long)]
        faucet_url: Option<String>,
    },

    NodeConfigApply {
        /// XRPL JSON-RPC URL.
        #[arg(long)]
        xrpl_url: String,
        /// Escrow r-address whose SignerList defines the cluster roster.
        #[arg(long)]
        escrow_address: String,
        /// Path to this node's `node-<i>.json` (output of `node-bootstrap`).
        #[arg(long)]
        node_entry: PathBuf,
        /// Where to write `signers_config.json`. Default `~/perp/signers_config.json`.
        #[arg(long)]
        output: Option<PathBuf>,
    },

    /// Phase 2.1c-B — generate a fresh XRPL escrow account, register the
    /// agreed N operator addresses as a SignerList, immediately disable
    /// master key, and persist the seed to the canonical file path.
    /// Replaces `setup_testnet_escrow.py`. Single-mode: `--faucet-url`
    /// is the only network-specific input — testnet ops provide it for
    /// auto-funding, mainnet ops omit and pre-fund.
    EscrowInit {
        /// XRPL JSON-RPC URL.
        #[arg(long)]
        xrpl_url: String,
        /// Signer entry as `name=raddress` (repeatable, requires N ≥ 2).
        #[arg(long = "signer", action = clap::ArgAction::Append, required = true, num_args = 1..)]
        signers: Vec<String>,
        /// Multisig quorum (e.g. 2 for 2-of-3). Must satisfy 1 ≤ quorum ≤ N.
        #[arg(long, default_value_t = 2)]
        quorum: u32,
        /// Where to persist the escrow seed. Default
        /// `~/.secrets/perp-dex-xrpl/escrow-testnet.json` (mode 0600).
        /// Mainnet operators pass an explicit path, e.g.
        /// `~/.secrets/perp-dex-xrpl/escrow-mainnet.json`.
        #[arg(long)]
        seed_file: Option<PathBuf>,
        /// Optional faucet URL for auto-funding the new escrow.
        /// Testnet/devnet only.
        #[arg(long)]
        faucet_url: Option<String>,
    },

    /// Phase 2.2-D — re-emit the master-installed SignerListSet via
    /// XRPL multisig so the enclave's `seal-initial` cosigner check
    /// (REQ-7.5 §3.4 step 6(e)) passes. Bridges the bootstrap-forge
    /// symmetry gap: XRPL requires master for the FIRST SignerListSet,
    /// but the enclave's seal-initial requires multisig-cosigned
    /// envelope. Drives via the orchestrator daemon's
    /// `/admin/signerlist-bootstrap-rotate` admin route, so the daemon
    /// must be running with `--signerlist-admin-listen`. After this
    /// lands the leader's enclave is bootstrapped; peers run
    /// `signerlist-seal-initial --seed-file <updated>` against the
    /// same tx_hash.
    SignerlistBootstrapRotate {
        /// Local orchestrator's signerlist-admin URL.
        #[arg(long, default_value = "http://127.0.0.1:9101")]
        admin_url: String,
        /// If true, build the tx and log it but do NOT submit / seal.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Escrow seed file to update on success with the new
        /// `signer_list_set_tx_hash`. Default
        /// `~/.secrets/perp-dex-xrpl/escrow-testnet.json`.
        #[arg(long)]
        seed_file: Option<PathBuf>,
        /// Don't update the seed file's `signer_list_set_tx_hash` on
        /// success (the on-chain tx still landed; updating the seed
        /// is a separate convenience).
        #[arg(long, default_value_t = false)]
        no_update_seed_file: bool,
    },

    /// Phase 2.2-B — seal the on-chain SignerList as the enclave's
    /// version=1 baseline. Each operator runs once after the founder
    /// publishes escrow + SignerListSet tx hash. Reads the seed file,
    /// fetches the signed tx blob + ledger index via XRPL `tx`
    /// (binary=true), decodes addresses, posts to enclave's
    /// `/v1/admin/signerlist/seal-initial`.
    SignerlistSealInitial {
        /// XRPL JSON-RPC URL.
        #[arg(long, default_value = "https://s.altnet.rippletest.net:51234")]
        xrpl_url: String,
        /// Escrow seed file (produced by `escrow-init`). Default
        /// `~/.secrets/perp-dex-xrpl/escrow-testnet.json`. Mainnet
        /// operators pass an explicit path.
        #[arg(long)]
        seed_file: Option<PathBuf>,
        /// Enclave REST API base URL (loopback only).
        #[arg(long, default_value = "https://localhost:9088/v1")]
        enclave_url: String,
        /// The escrow this ceremony is MEANT to seal, named
        /// explicitly. Required, and checked against the seed file.
        ///
        /// Why a flag and not just the file: on 2026-10-08 the
        /// canonical seed path held a RETIRED escrow on three of the
        /// four machines, including the host ceremonies are driven
        /// from — the live seed was on sgx-node-1 only. Sealing is
        /// the sharpest consumer of that file: it would have sealed
        /// a dead account and a previous generation's signer set as
        /// the enclave's version=1 authority, silently, because
        /// nothing compared the file against the running cluster.
        /// Read the live value off any node, no auth needed:
        /// `curl -s http://localhost:3000/v1/system/status | jq -r .deposit_address`
        #[arg(long)]
        expect_escrow: String,
    },

    /// Revoke ONE leaked session key, by rotating it to a value
    /// nobody holds.
    ///
    /// A session key never expires: `ecall_validate_session_key` is a
    /// pool lookup plus a `ct_memcmp`, and the pool survives Path-A.
    /// So a key that leaks stays valid until it is rotated, and the
    /// 2026-10-08 inventory found thirteen historically-real ones in
    /// git — seven of them in a PUBLIC repository.
    ///
    /// Run it ON the node whose pool holds the account. It validates
    /// the old key first (so "already dead" is distinguished from a
    /// real revocation), rotates, then validates again and FAILS if
    /// the old key still authenticates — a 200 from the enclave is a
    /// claim, not a result.
    ///
    /// By default the new value is discarded, which is the point: the
    /// signing key survives but nothing can present a credential for
    /// it again. Pass `--save-new` only if the account must stay
    /// drivable.
    RevokeSessionKey {
        /// Enclave REST API base URL (loopback only).
        #[arg(long, default_value = "https://localhost:9088/v1")]
        enclave_url: String,
        /// The pool account, `0x` + 40 hex. Public, so a flag is fine.
        #[arg(long)]
        address: String,
        /// File holding the key to revoke. A FILE, not a flag value:
        /// an argument is visible in `ps` to every local user, which
        /// is the same exposure this command exists to clean up.
        #[arg(long)]
        key_file: PathBuf,
        /// Directory of configs defining which keys are IN USE; the
        /// command refuses to rotate any of them, and refuses outright
        /// if it finds none — an empty set means a wrong directory, not
        /// an all-clear.
        #[arg(long, default_value = "/home/azureuser/perp")]
        in_use_dir: PathBuf,
        /// Keep the new value at this path (mode 0600) instead of
        /// discarding it. Only when the account must remain drivable.
        #[arg(long)]
        save_new: Option<PathBuf>,
    },

    /// decision (b): sign a membership-transition DESCRIPTOR with the governance key, producing
    /// the `descriptor_sigs` that `/admin/membership-change` carries to each node's enclave
    /// consent. The enclave recomputes this digest in-enclave and verifies the signature against
    /// the BAKED governance key, so a signature from the wrong key — or over the wrong fields —
    /// is refused there. This tool computes the digest EXACTLY as the enclave does (pinned
    /// cross-language) and refuses outright if the key file does not derive to the baked pub.
    SignDescriptorDigest {
        /// ONE governance role's OpenSSH private key (ed25519, unencrypted for the testnet
        /// practice), e.g. `<role-dir>/gov-role.key`. Run once per role; combine the outputs with
        /// `gov-combine-sigs`. A FILE, never an argv value.
        #[arg(long, alias = "role-key")]
        key_file: PathBuf,
        /// Transition kind: `add`, `remove`, or `set`.
        #[arg(long)]
        op: String,
        /// The cluster escrow r-address (the transition is bound to it).
        #[arg(long)]
        escrow: String,
        /// The epoch this transition moves TO (= current sealed epoch + 1). Read it from the
        /// cluster; a wrong value is refused in-enclave (chain check).
        #[arg(long)]
        proposed_epoch: u64,
        /// 32-byte hash-chain link to the CURRENT epoch, hex. Must equal the node's sealed epoch
        /// digest or the enclave refuses (-43).
        #[arg(long)]
        prev_epoch_hash: String,
        /// The full proposed signer set as r-addresses (equal weight 1 each, cluster convention).
        /// Repeat the flag per signer. Used to compute the set hash the descriptor binds.
        #[arg(long = "signer")]
        signers: Vec<String>,
        /// The proposed SignerQuorum.
        #[arg(long)]
        quorum: u32,
        /// For `add`: the new member's MRENCLAVE, hex. Omit (or all-zero) for `remove`/`set`.
        #[arg(long)]
        new_member_mrenclave: Option<String>,
        /// TEST-ONLY override of the governance ROLE keys (hex; repeat once per role) the key is
        /// self-checked against, = the role keys BAKED into the TARGET enclave measurement.
        /// Defaults to the authority baked into this binary. Set ONLY for a test measurement.
        #[arg(long)]
        expect_gov_pub: Vec<String>,
        /// TEST-ONLY, with `--expect-gov-pub`: the threshold of distinct roles (default: the
        /// smallest strict majority of the roles given).
        #[arg(long)]
        expect_gov_threshold: Option<usize>,
        /// Also write this role's signature to a file (`perp-gov-role-sig v1`), the input of
        /// `gov-combine-sigs`. Nothing in it is secret.
        #[arg(long)]
        sig_out: Option<PathBuf>,
    },

    /// Sign a trusted-MRENCLAVE allowlist operation with the governance key, producing the
    /// `descriptor_sigs_hex` that `/admin/mrenclave-govern` must carry. The enclave re-derives
    /// SHA-256("PERP_MRENCLAVE_GOV_DESCRIPTOR_v2" || op || mrenclave || escrow || le64(epoch) ||
    /// prev_allowlist_hash || governing_mrenclave || membership_epoch_digest) and verifies it
    /// against the BAKED governance key; this tool computes it identically (pinned
    /// cross-language) and refuses if the key is not the baked one. Read, on a node, right before
    /// signing: `--proposed-epoch` (= allowlist_epoch + 1) and `--prev-allowlist-hash`
    /// (= allowlist_digest) from GET /v1/admin/mrenclaves/status; `--governing-mrenclave` from
    /// GET /version; `--membership-epoch-digest` from GET /v1/admin/signerlist/epoch-digest. The
    /// descriptor is valid only in that generation: if any of them moves before the op is
    /// applied, the enclave refuses (-19) and you re-sign.
    /// Sign a UNL policy update (freshness anchor + SPV quorum fraction) with the governance
    /// key, producing the `descriptor_sigs_hex` that `/admin/unl-policy` must carry. The enclave
    /// re-derives SHA-256("PERP_UNL_POLICY_GOV_DESCRIPTOR_v1" || escrow || le64(epoch) ||
    /// prev_unl_hash || le64(pinned_ledger_seq) || le32(quorum_num) || le32(quorum_den) ||
    /// governing_mrenclave || membership_epoch_digest) and verifies it against the BAKED key.
    /// Read, on a node, right before signing: `--proposed-epoch` (= unl_epoch + 1) and
    /// `--prev-unl-hash` (= digest) from GET /v1/admin/unl/status; `--governing-mrenclave` from
    /// GET /version; `--membership-epoch-digest` from GET /v1/admin/signerlist/epoch-digest. The
    /// host cannot change the anchor you sign: any other value is refused (-18).
    SignUnlPolicyDescriptor {
        /// ONE governance role's OpenSSH private key (ed25519), e.g. `<role-dir>/gov-role.key`.
        /// Run once per role; combine the outputs with `gov-combine-sigs`. A FILE, never argv.
        #[arg(long, alias = "role-key")]
        key_file: PathBuf,
        /// The cluster escrow r-address.
        #[arg(long)]
        escrow: String,
        /// unl_epoch + 1, from unl/status.
        #[arg(long)]
        proposed_epoch: u64,
        /// The current record digest, 32-byte hex, from unl/status.
        #[arg(long)]
        prev_unl_hash: String,
        /// The freshness anchor to pin (a recently validated ledger).
        #[arg(long)]
        pinned_ledger_seq: u64,
        /// SPV quorum fraction numerator (>= 80% with the denominator).
        #[arg(long)]
        quorum_num: u32,
        /// SPV quorum fraction denominator.
        #[arg(long)]
        quorum_den: u32,
        /// MRENCLAVE of the enclave that will verify this (its /version), 32-byte hex.
        #[arg(long)]
        governing_mrenclave: String,
        /// That enclave's signer-list epoch digest, 32-byte hex.
        #[arg(long)]
        membership_epoch_digest: String,
        /// TEST-ONLY override of the governance ROLE keys (hex; repeat once per role), for a test
        /// measurement founded with throwaway keys. Defaults to the authority baked into this binary.
        #[arg(long)]
        expect_gov_pub: Vec<String>,
        /// TEST-ONLY, with `--expect-gov-pub`: the threshold of distinct roles (default: the
        /// smallest strict majority of the roles given).
        #[arg(long)]
        expect_gov_threshold: Option<usize>,
        /// Also write this role's signature to a file (`perp-gov-role-sig v1`), the input of
        /// `gov-combine-sigs`. Nothing in it is secret.
        #[arg(long)]
        sig_out: Option<PathBuf>,
    },

    /// #225 E2: sign a change of the replicated log's OWN UNL trust dials (a UNL_POLICY log entry that
    /// changes quorum_num/quorum_den) with ONE governance role key. The enclave re-derives
    /// SHA-256("PERP_UNL_LOG_POLICY_GOV_DESCRIPTOR_v1" || escrow || le64(epoch) || prev_hash ||
    /// le64(pinned_ledger_seq) || le32(quorum_num) || le32(quorum_den) || governing_mrenclave ||
    /// membership_epoch_digest) (perp_log_trust_gov_digest) and requires the baked threshold of
    /// distinct roles over it. This is the LOG chain's domain: a `sign-unl-policy-descriptor`
    /// signature (the node chain's) is refused there, and vice versa. Read, on a member, right before
    /// signing, from its enclave's GET /v1/perp/log/trust: `--proposed-epoch` (= unl_epoch + 1) and
    /// `--prev-hash` (= digest); `--governing-mrenclave` from GET /version;
    /// `--membership-epoch-digest` from GET /v1/admin/signerlist/epoch-digest. An anchor-only step
    /// (dials unchanged) carries NO owner signature: do not sign one.
    SignLogUnlPolicyDescriptor {
        /// ONE governance role's OpenSSH private key (ed25519), e.g. `<role-dir>/gov-role.key`.
        /// Run once per role; combine the outputs with `gov-combine-sigs`. A FILE, never argv.
        #[arg(long, alias = "role-key")]
        key_file: PathBuf,
        /// The cluster escrow r-address.
        #[arg(long)]
        escrow: String,
        /// The log trust section's unl_epoch + 1.
        #[arg(long)]
        proposed_epoch: u64,
        /// The log trust section's digest, 32-byte hex.
        #[arg(long)]
        prev_hash: String,
        /// The freshness anchor of the step (not below the section's; within 256 ledgers below the
        /// ledger the entry proves).
        #[arg(long)]
        pinned_ledger_seq: u64,
        /// The new SPV quorum numerator (>= 80% with the denominator).
        #[arg(long)]
        quorum_num: u32,
        /// The new SPV quorum denominator.
        #[arg(long)]
        quorum_den: u32,
        /// MRENCLAVE of the members' enclaves (their /version), 32-byte hex.
        #[arg(long)]
        governing_mrenclave: String,
        /// Their signer-list epoch digest, 32-byte hex.
        #[arg(long)]
        membership_epoch_digest: String,
        /// TEST-ONLY override of the governance ROLE keys (hex; repeat once per role), for a test
        /// measurement founded with throwaway keys. Defaults to the authority baked into this binary.
        #[arg(long)]
        expect_gov_pub: Vec<String>,
        /// TEST-ONLY, with `--expect-gov-pub`: the threshold of distinct roles (default: the
        /// smallest strict majority of the roles given).
        #[arg(long)]
        expect_gov_threshold: Option<usize>,
        /// Also write this role's signature to a file (`perp-gov-role-sig v1`), the input of
        /// `gov-combine-sigs`. Nothing in it is secret.
        #[arg(long)]
        sig_out: Option<PathBuf>,
    },

    /// Inc 11 (owner, offline): sign the replicated log's GENESIS descriptor with the governance key.
    /// Prints the 52-byte descriptor and the signature that every member's operator passes to
    /// `log-genesis`. The signature binds the escrow, the enclave build (MRENCLAVE) and the roster
    /// generation (signer-list epoch digest): it seeds nothing else.
    SignLogGenesisDescriptor {
        /// ONE governance role's OpenSSH private key (ed25519), e.g. `<role-dir>/gov-role.key`.
        /// Run once per role; combine the outputs with `gov-combine-sigs`. A FILE, never argv.
        #[arg(long, alias = "role-key")]
        key_file: PathBuf,
        /// The cluster escrow r-address.
        #[arg(long)]
        escrow: String,
        /// The validated XRPL ledger the log's UNL section is anchored at (its freshness anchor).
        #[arg(long)]
        pinned_ledger_seq: u64,
        /// The SPV quorum, num/den (at least 80%).
        #[arg(long)]
        quorum_num: u32,
        #[arg(long)]
        quorum_den: u32,
        /// The state's price-publisher disabled mask at genesis (the enclave refuses another value).
        #[arg(long, default_value_t = 0)]
        publisher_mask: u64,
        /// The state's price-publisher restrict seq at genesis (the enclave refuses another value).
        #[arg(long, default_value_t = 0)]
        restrict_seq: u64,
        /// MRENCLAVE of the members' enclaves (their /version), 32-byte hex.
        #[arg(long)]
        governing_mrenclave: String,
        /// Their signer-list epoch digest (/v1/admin/signerlist/epoch-digest), 32-byte hex.
        #[arg(long)]
        membership_epoch_digest: String,
        /// TEST-ONLY override of the governance ROLE keys (hex; repeat once per role), for a test
        /// measurement founded with throwaway keys. Defaults to the authority baked into this binary.
        #[arg(long)]
        expect_gov_pub: Vec<String>,
        /// TEST-ONLY, with `--expect-gov-pub`: the threshold of distinct roles (default: the
        /// smallest strict majority of the roles given).
        #[arg(long)]
        expect_gov_threshold: Option<usize>,
        /// Also write this role's signature to a file (`perp-gov-role-sig v1`), the input of
        /// `gov-combine-sigs`. Nothing in it is secret.
        #[arg(long)]
        sig_out: Option<PathBuf>,
    },

    /// Inc 11 (each member's operator, on their own node): seed THIS node's replicated log from the
    /// owner-signed genesis descriptor. Refuses, with the reason, unless the enclave is not yet in log
    /// mode, runs the MRENCLAVE and roster generation the descriptor was signed for, and has its attested
    /// clock set. Prints the resulting chain hash and view: every member must print the same.
    LogGenesis {
        /// This node's enclave (loopback).
        #[arg(long, default_value = "https://localhost:9088/v1")]
        enclave_url: String,
        /// The 52-byte descriptor, hex (from sign-log-genesis-descriptor).
        #[arg(long)]
        descriptor: String,
        /// The governance signature(s), hex (from sign-log-genesis-descriptor).
        #[arg(long)]
        gov_sigs: String,
        /// The MRENCLAVE the descriptor was signed for, 32-byte hex.
        #[arg(long)]
        expect_mrenclave: String,
        /// The signer-list epoch digest the descriptor was signed for, 32-byte hex.
        #[arg(long)]
        expect_membership_epoch_digest: String,
        /// TEST-ONLY override of the governance ROLE keys (hex; repeat once per role), for a test
        /// measurement founded with throwaway keys. Defaults to the authority baked into this binary.
        #[arg(long)]
        expect_gov_pub: Vec<String>,
        /// TEST-ONLY, with `--expect-gov-pub`: the threshold of distinct roles (default: the
        /// smallest strict majority of the roles given).
        #[arg(long)]
        expect_gov_threshold: Option<usize>,
    },

    /// Assemble per-role governance signatures into ONE bundle for any governance descriptor
    /// (membership, allowlist, UNL policy, log UNL policy, log genesis). Each `--sig-file` is the `--sig-out` of
    /// one role's sign command over the SAME descriptor. Refuses unless every file verifies, is by
    /// a governance role key, and at least the threshold of DISTINCT roles signed (the same role
    /// twice counts once). Prints `descriptor_sigs_hex`: the value the request carries.
    GovCombineSigs {
        /// A role signature file (repeat once per role).
        #[arg(long = "sig-file", required = true)]
        sig_files: Vec<PathBuf>,
        /// The descriptor digest the signatures must be over (as printed by the sign command).
        /// Optional cross-check; all files must agree with each other regardless.
        #[arg(long)]
        expect_digest: Option<String>,
        /// TEST-ONLY override of the governance ROLE keys (hex; repeat once per role).
        #[arg(long)]
        expect_gov_pub: Vec<String>,
        /// TEST-ONLY, with `--expect-gov-pub`: the threshold of distinct roles.
        #[arg(long)]
        expect_gov_threshold: Option<usize>,
        /// Also write the bundle (hex, one line) to this file.
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// One governance role's signature authorizing a state migration (an MRENCLAVE upgrade) from
    /// one measurement to another on this escrow. The new enclave refuses to import without the
    /// threshold of these. Combine the role signatures with `gov-combine-sigs` and pass the bundle
    /// as migration_gov_sigs_hex in the /admin/path-a/migrate-state request.
    /// Escrow posture: ONE governance role's signature authorizing a node's enclave to clear a
    /// latched NOT-OK escrow posture. Read clear_epoch (+1), ledger and reasons from the node's
    /// `GET /v1/perp/escrow-posture/status`, the generation from `/version` and the signer-list epoch
    /// digest. Run once per role; combine with `gov-combine-sigs`; submit with `escrow-posture-clear`.
    SignEscrowPostureClearDescriptor {
        /// ONE governance role's OpenSSH private key (ed25519). A FILE, never argv.
        #[arg(long, alias = "role-key")]
        key_file: PathBuf,
        /// The cluster escrow r-address.
        #[arg(long)]
        escrow: String,
        /// The node's clear_epoch + 1.
        #[arg(long)]
        clear_epoch: u64,
        /// The ledger of the NOT-OK verdict (status `ledger`).
        #[arg(long)]
        bad_ledger: u64,
        /// The NOT-OK reasons bitmask (status `reasons`).
        #[arg(long)]
        bad_reasons: u32,
        /// MRENCLAVE of the enclave that will verify this (its /version), 32-byte hex.
        #[arg(long)]
        governing_mrenclave: String,
        /// That enclave's signer-list epoch digest, 32-byte hex.
        #[arg(long)]
        membership_epoch_digest: String,
        /// TEST-ONLY override of the governance ROLE keys (hex; repeat once per role).
        #[arg(long)]
        expect_gov_pub: Vec<String>,
        /// TEST-ONLY, with `--expect-gov-pub`: the threshold of distinct roles.
        #[arg(long)]
        expect_gov_threshold: Option<usize>,
        /// Also write this role's signature to a file (`perp-gov-role-sig v1`), the input of
        /// `gov-combine-sigs`. Nothing in it is secret.
        #[arg(long)]
        sig_out: Option<PathBuf>,
    },

    /// Escrow posture: submit the combined role signatures to THIS node's enclave. Run on the node.
    EscrowPostureClear {
        #[arg(long, default_value = "https://localhost:9088/v1")]
        enclave_url: String,
        /// The node's clear_epoch + 1 (the value the roles signed).
        #[arg(long)]
        clear_epoch: u64,
        /// `descriptor_sigs_hex` from `gov-combine-sigs`.
        #[arg(long)]
        gov_sigs_hex: String,
    },

    /// One governance role's signature over a JOIN TICKET: the request a joining node's
    /// orchestrator records (`join-ticket-pending` prints it; save it to a file). Every signed field
    /// is printed before signing; the digest is recomputed from the fields. Combine the role
    /// signatures with `gov-combine-sigs`, then hand them to the node with `join-ticket-supply`.
    SignJoinTicket {
        /// ONE governance role's OpenSSH private key (ed25519). A FILE, never argv.
        #[arg(long, alias = "role-key")]
        key_file: PathBuf,
        /// The request JSON (the output of `join-ticket-pending`).
        #[arg(long)]
        request: PathBuf,
        /// TEST-ONLY override of the governance role keys (see `sign-descriptor-digest`).
        #[arg(long)]
        expect_gov_pub: Vec<String>,
        #[arg(long)]
        expect_gov_threshold: Option<usize>,
        /// Also write this role's signature to a file, the input of `gov-combine-sigs`.
        #[arg(long)]
        sig_out: Option<PathBuf>,
    },

    /// Print this joining node's outstanding join ticket request (JSON), or `null`.
    JoinTicketPending {
        /// The join admin listener: the socket path given to --join-admin-listen.
        #[arg(long)]
        admin: String,
    },

    /// Hand the combined governance signatures for the outstanding join ticket to this node.
    JoinTicketSupply {
        /// The join admin listener: the socket path given to --join-admin-listen.
        #[arg(long)]
        admin: String,
        /// The request's epoch.
        #[arg(long)]
        authority_epoch: u64,
        /// The request's join nonce (hex).
        #[arg(long)]
        join_nonce: String,
        /// `descriptor_sigs_hex` from `gov-combine-sigs`.
        #[arg(long)]
        descriptor_sigs: String,
    },

    SignPathaMigrateDescriptor {
        /// ONE governance role's OpenSSH private key (ed25519). A FILE, never argv.
        #[arg(long, alias = "role-key")]
        key_file: PathBuf,
        /// The cluster escrow r-address.
        #[arg(long)]
        escrow: String,
        /// The running (old) measurement, 32-byte hex.
        #[arg(long)]
        mrenclave_old: String,
        /// The upgrade (new) measurement, 32-byte hex.
        #[arg(long)]
        mrenclave_new: String,
        /// TEST-ONLY override of the governance ROLE keys (hex; repeat once per role).
        #[arg(long)]
        expect_gov_pub: Vec<String>,
        /// TEST-ONLY, with `--expect-gov-pub`: the threshold of distinct roles.
        #[arg(long)]
        expect_gov_threshold: Option<usize>,
        /// Also write this role's signature to a file (`perp-gov-role-sig v1`), the input of
        /// `gov-combine-sigs`. Nothing in it is secret.
        #[arg(long)]
        sig_out: Option<PathBuf>,
    },

    SignMrenclaveGovernDescriptor {
        /// ONE governance role's OpenSSH private key (ed25519), e.g. `<role-dir>/gov-role.key`.
        /// Run once per role; combine the outputs with `gov-combine-sigs`. A FILE, never argv.
        #[arg(long, alias = "role-key")]
        key_file: PathBuf,
        /// `add` or `remove`.
        #[arg(long)]
        op: String,
        /// The target measurement, 32-byte hex.
        #[arg(long)]
        mrenclave: String,
        /// The cluster escrow r-address.
        #[arg(long)]
        escrow: String,
        /// allowlist_epoch + 1, from mrenclaves/status.
        #[arg(long)]
        proposed_epoch: u64,
        /// allowlist_digest (the current head), 32-byte hex, from mrenclaves/status.
        #[arg(long)]
        prev_allowlist_hash: String,
        /// MRENCLAVE of the enclave that will verify this (its /version), 32-byte hex.
        #[arg(long)]
        governing_mrenclave: String,
        /// That enclave's signer-list epoch digest (/v1/admin/signerlist/epoch-digest), 32-byte hex.
        #[arg(long)]
        membership_epoch_digest: String,
        /// TEST-ONLY override of the governance ROLE keys (hex; repeat once per role), for a test
        /// measurement founded with throwaway keys. Defaults to the authority baked into this binary.
        #[arg(long)]
        expect_gov_pub: Vec<String>,
        /// TEST-ONLY, with `--expect-gov-pub`: the threshold of distinct roles (default: the
        /// smallest strict majority of the roles given).
        #[arg(long)]
        expect_gov_threshold: Option<usize>,
        /// Also write this role's signature to a file (`perp-gov-role-sig v1`), the input of
        /// `gov-combine-sigs`. Nothing in it is secret.
        #[arg(long)]
        sig_out: Option<PathBuf>,
    },

    /// Phase 2.1c-E — node-local deploy. Each operator runs this on
    /// their own VM after `cargo build` + Docker `enclave.signed.so`
    /// production. Stops local services, backs up prior binaries with
    /// a timestamp suffix, installs new binaries, restarts the enclave
    /// only. Orchestrator stays STOPPED — operator runs
    /// `node-config-apply` (Phase 2.1c-C) afterwards to bring it back
    /// up with the discovered roster.
    NodeDeploy {
        /// Path to the freshly-built perp-dex-orchestrator binary.
        #[arg(long)]
        orchestrator: PathBuf,
        /// Path to the freshly-built `dist-azure/` directory containing
        /// enclave.signed.so + perp-dex-server + (optional) build-manifest.txt.
        #[arg(long)]
        enclave_dist: PathBuf,
        /// REQ-8 Path A: deploy NEW enclave alongside the still-running
        /// OLD on port 9089 + /home/azureuser/perp-next/. Refuses if
        /// OLD service is not active, NEW unit file is missing,
        /// /home/azureuser/perp-next/ is not empty, or port 9089 is
        /// occupied. After success, operator drives the migration
        /// ceremony via POST /admin/migrate-state on OLD's orchestrator
        /// (commit 11).
        #[arg(long, default_value_t = false)]
        side_by_side: bool,
    },

    /// #131 P3 — arm the SPV-deposit boundary, the step that had no caller.
    ///
    /// Until this runs, every proven deposit refuses with -85, so `PERP_DEPOSIT_SPV=1` alone
    /// produces a log full of refusals and not one credited deposit. Takes no value: the
    /// enclave copies its own sealed reserves floor, so there is no number for this side to
    /// supply and therefore none for it to get wrong.
    ///
    /// Reports -62 (already armed) as the NO-OP it is, and -84 (no custody baseline proven)
    /// as the PREREQUISITE it is rather than something to retry.
    ArmSpvDepositBoundary {
        /// Enclave REST API base URL (must be loopback per O-L4)
        #[arg(long, default_value = "https://localhost:9088/v1")]
        enclave_url: String,
    },

    /// REQ-β4.2 — Path A pre-flight capacity check (the STATIC half of the
    /// operator-safety gate). Reads the node's sealed state and STOPs, BEFORE
    /// any «go», if it exceeds a migration capacity limit (export buffer,
    /// enclave heap peak, manifest / per-shard file counts). Run this — and the
    /// `--dry-run` rehearsal — before driving the ceremony. Read-only; exits
    /// non-zero on breach. Thresholds are fixed invariants, not tunable.
    MigratePreflight {
        /// Path to the OLD enclave's sealed-state dir (e.g. ~/perp/accounts).
        #[arg(long)]
        accounts_dir: PathBuf,
    },

    /// Log-mode upgrade tooling: quiesce THIS node's log producer (it begins no new batch; the
    /// follower keeps applying). Talks to this node's log admin listener (--log-propose-listen).
    /// Reversible with `log-resume`; a restart of the orchestrator clears it.
    LogQuiesce {
        /// The log admin listener: the socket path given to --log-propose-listen.
        #[arg(long)]
        admin: String,
    },

    /// Log-mode upgrade tooling: resume THIS node's log producer after `log-quiesce`.
    LogResume {
        /// The log admin listener: the socket path given to --log-propose-listen.
        #[arg(long)]
        admin: String,
    },

    /// Approve, on THIS node, the exact content of a peer's delegation / governance / repro signing
    /// request for --ttl-secs (1..=86400). Such requests are signed only under a live approval from this
    /// node's operator; given before the request arrives it is signed on arrival, given after it the
    /// held request is signed then. Talks to this node's log admin listener (--log-propose-listen).
    SigningApprove {
        /// The log admin listener: the socket path given to --log-propose-listen.
        #[arg(long)]
        admin: String,
        /// delegation | governance | repro
        #[arg(long)]
        kind: String,
        /// delegation: the new MRENCLAVE (64 hex digits)
        #[arg(long)]
        mrenclave_new: Option<String>,
        /// delegation: the ceremony nonce (64 hex digits)
        #[arg(long)]
        ceremony_nonce: Option<String>,
        /// governance: add | remove
        #[arg(long)]
        op: Option<String>,
        /// governance, repro: the MRENCLAVE (64 hex digits)
        #[arg(long)]
        mrenclave: Option<String>,
        /// governance: the proposed allowlist epoch
        #[arg(long)]
        proposed_epoch: Option<u64>,
        /// governance: the current allowlist head hash (64 hex digits)
        #[arg(long)]
        prev_allowlist_hash: Option<String>,
        /// How long the approval stays live, in seconds (1..=86400)
        #[arg(long)]
        ttl_secs: u64,
    },

    /// List the peers' delegation / governance / repro signing requests held on THIS node for
    /// operator approval, and the live approvals. Talks to this node's log admin listener.
    SigningPending {
        /// The log admin listener: the socket path given to --log-propose-listen.
        #[arg(long)]
        admin: String,
    },

    /// Log-mode upgrade tooling: drop held E8/E9 set-change proposals from THIS node's book only
    /// (nothing is sent to the other members). Without --blob-sha256 every held one is dropped.
    LogProposalsDrop {
        /// The log admin listener: the socket path given to --log-propose-listen.
        #[arg(long)]
        admin: String,
        /// The SHA-256 (hex) of the blob to drop, as the propose route answered.
        #[arg(long)]
        blob_sha256: Option<String>,
    },

    /// Log-mode upgrade tooling: the consistent-cut preflight before a Path-A export. Reads every
    /// member's /v1/system/status and prints PASS (exit 0) only if all are quiesced, report the same
    /// (seq, chain hash, view digest), have the head batch stored and certified, hold no E8/E9
    /// proposal and no open builder; otherwise names each failed condition (exit 1). A member that
    /// cannot be read exits 2.
    LogCutPreflight {
        /// A member's API base URL (repeat for every member, e.g. three times).
        #[arg(long = "member", required = true)]
        members: Vec<String>,
        /// The oldest cut read accepted, seconds.
        #[arg(long, default_value_t = log_cut::MAX_CUT_AGE_MS / 1000)]
        max_age_secs: u64,
    },

    /// Log-mode upgrade tooling, E9 step 1 (no key): the fields an allowlist operation's governance
    /// descriptor binds, read from this node's enclave, and their digest. The governance key holder
    /// signs them OFFLINE with `sign-mrenclave-govern-descriptor`; then `log-allowlist-propose`.
    LogAllowlistBuild {
        /// The log admin listener (--log-propose-listen of a member with --signers-config).
        #[arg(long)]
        admin: String,
        /// add | remove
        #[arg(long, default_value = "add")]
        op: String,
        /// The measurement to admit (or remove), 64 hex chars.
        #[arg(long)]
        mrenclave: String,
    },

    /// Log-mode upgrade tooling, E9 step 2: collect the members' quorum and the reproducible-build
    /// proof, encode the E9 with the offline governance signature, and hand it to the log (the leader
    /// carries it). Refused if the allowlist head moved since step 1. Check with `log-allowlist-check`.
    LogAllowlistPropose {
        #[arg(long)]
        admin: String,
        #[arg(long, default_value = "add")]
        op: String,
        #[arg(long)]
        mrenclave: String,
        /// From step 1.
        #[arg(long)]
        proposed_epoch: u64,
        /// From step 1, 64 hex chars.
        #[arg(long)]
        prev_allowlist_hash: String,
        /// The offline signer's output (the bare hex, or its printed `descriptor_sigs_hex:` line).
        #[arg(long)]
        descriptor_sigs_file: PathBuf,
    },

    /// Log-mode upgrade tooling: the allowlist read-back. PASS (exit 0) when every member reports the
    /// same replicated allowlist head (epoch and digest), at --expect-epoch when given; FAIL (exit 1)
    /// names each difference; an unreadable member exits 2.
    LogAllowlistCheck {
        #[arg(long = "member", required = true)]
        members: Vec<String>,
        #[arg(long)]
        expect_epoch: Option<u64>,
    },

    /// §10.5 PRE-MIGRATION GATE — the β18 two-binary upgrade corpus, ceremony half.
    ///
    /// LOOPBACK ONLY, and refused otherwise before anything is contacted: this performs a REAL
    /// Path-A migration between two throwaway SIM servers on this host. Aimed at the cluster it
    /// would export and retire a live node.
    ///
    /// It proves the LOADER and the ceremony mechanics. It proves NOTHING about reproducible
    /// builds or operator independence — one machine builds both binaries and two accounts on one
    /// enclave sign the reproducibility proof, so that bundle asserts a falsehood and is contained
    /// by its keys being throwaway accounts no production SignerList holds.
    UpgradeCorpusCeremony {
        /// OLD (β17) enclave REST base, e.g. https://localhost:9097/v1
        #[arg(long)]
        old_url: String,
        /// NEW (β18) enclave REST base, e.g. https://localhost:9098/v1
        #[arg(long)]
        new_url: String,
        /// NEW's MRENCLAVE, 64 hex chars
        #[arg(long)]
        mrenclave_new: String,
        /// Escrow account id, 40 hex chars — any value for a corpus run; it only binds the epoch.
        #[arg(long)]
        escrow: String,
        /// Repeatable: `address:session_key_hex:compressed_pubkey_hex`. At least TWO are required,
        /// because the allowlist's reproducibility floor is 2 distinct signers.
        #[arg(long = "signer", action = clap::ArgAction::Append, num_args = 1..)]
        signers: Vec<String>,
        /// Skip genesis when a SignerList is already sealed on both nodes.
        #[arg(long)]
        skip_genesis: bool,
        /// Stop after genesis, before admitting NEW and running the ceremony.
        ///
        /// Needed because ONLY the startup load populates the enclave's in-memory SignerList
        /// cache: genesis seals the list to disk, but the running enclave still answers
        /// NOT_BOOTSTRAPPED (-23) until it is restarted. "Genesis succeeded" and "the node can
        /// use it" are different states. The caller restarts both nodes between the two phases.
        #[arg(long)]
        stop_after_genesis: bool,
        /// (b)/(B): the TEST gov key (ed25519 OpenSSH) for a (b)-gated measurement (e.g. the M_test
        /// rehearsal). The corpus signs the genesis descriptor internally with it after generating
        /// the founding pool. Omit for a pre-(b) corpus run. THROWAWAY test key only — never the
        /// real perp gov key in automation.
        #[arg(long)]
        genesis_gov_key: Option<PathBuf>,
    },
}

#[derive(Parser, Debug)]
struct RunArgs {
    /// Enclave REST API base URL
    #[arg(long, default_value = "https://localhost:9088/v1")]
    enclave_url: String,

    /// XRPL JSON-RPC URL
    #[arg(long, default_value = "https://s.altnet.rippletest.net:51234")]
    xrpl_url: String,

    /// XRPL escrow account r-address
    #[arg(long)]
    escrow_address: Option<String>,

    /// #131 AC-BASE: RLUSD issuer classic r-address, PINNED into the custody
    /// baseline hash. Required for this node to co-sign a baseline; without it
    /// the node never contributes a baseline signature (fail-closed).
    #[arg(long)]
    rlusd_issuer: Option<String>,

    /// #131 AC-BASE: this node's shard_id, bound into the baseline hash.
    /// Single-shard testnet = 0.
    #[arg(long, default_value_t = 0)]
    shard_id: u32,

    /// Path to escrow config JSON file (fallback for --escrow-address)
    #[arg(long, default_value = "/tmp/perp-9088/escrow_account.json")]
    escrow_config: PathBuf,

    /// Price update interval in seconds
    #[arg(long, default_value_t = 5)]
    price_interval: u64,

    /// Liquidation scan interval in seconds
    #[arg(long, default_value_t = 10)]
    liquidation_interval: u64,

    /// API server listen address
    #[arg(long, default_value = "0.0.0.0:3000")]
    api_listen: String,

    /// Market name
    #[arg(long, default_value = "XRP-USD-PERP")]
    market: String,

    /// P2P listen address (libp2p multiaddr)
    #[arg(long, default_value = "/ip4/0.0.0.0/tcp/4001")]
    p2p_listen: String,

    /// P2P peers to connect to (multiaddr, comma-separated)
    #[arg(long)]
    p2p_peers: Option<String>,

    /// The cluster's member peers: comma-separated libp2p peer ids (each operator lists every member).
    /// When set, election and signing messages are accepted only from members, by signed author and
    /// relay. Required by the replicated-log transport.
    #[arg(long)]
    member_peers: Option<String>,

    /// Directory of this node's replicated-log store. With --member-peers and a local signer it turns on
    /// the log follower. An enclave in log mode refuses to run without all three.
    #[arg(long)]
    log_store_dir: Option<PathBuf>,

    /// O-c state transfer: the members share this machine (the SIM cluster), so the receiver attests its
    /// transfer key with an LA report to the sender instead of a DCAP quote.
    #[arg(long)]
    log_xfer_same_platform: bool,

    /// #225 G5: the admin listener (a unix socket path; a TCP port is refused) for set-change proposals
    /// (`POST /v1/admin/log/propose`, E8 membership epoch / E9 MRENCLAVE allowlist) in log mode.
    /// The same listener takes the operator's approvals of peers' delegation / governance / repro
    /// signing requests (`signing-approve`, `signing-pending`). Without it no approval can be given,
    /// so those requests are held unsigned until they expire.
    #[arg(long)]
    log_propose_listen: Option<String>,

    /// The admin listener (a unix socket path, or a loopback port) of a node that JOINS a signer set
    /// at epoch > 1: `join-ticket-pending` reads the governance join ticket request its join brain
    /// recorded, `join-ticket-supply` hands back the roles' signatures. Without it such a join waits.
    #[arg(long)]
    join_admin_listen: Option<String>,

    /// Upgrade tooling: start with this node's log producer QUIESCED (it begins no batch until an
    /// operator resumes it: `POST /v1/admin/log/resume` on --log-propose-listen). Default off: a
    /// restart always comes up producing, and the quiesce itself is never persisted.
    #[arg(long)]
    log_start_quiesced: bool,

    /// Upgrade tooling: propose withdrawal settle kind 5 (R-f, a Payment included with a tec result)
    /// into the log. Default OFF. Turn it on only after EVERY member runs an R-f-capable enclave: an
    /// enclave that predates R-f refuses kind 5 at add, and a member that predates it cannot apply a
    /// batch carrying one. Off, a tec-failed row is proposed as a finalize, as before R-f (the enclave
    /// refuses it; the row backs off and needs an operator).
    /// The same flag also enables kind 6 (R-f proven historically, for a tec row whose own ledger has
    /// no buffered validations or is below the pin), which is used only while kind 5 is on, this
    /// node's enclave reports `wd_settle_kind6`, and every other member reports it too; otherwise
    /// such a row stays pending.
    #[arg(long)]
    log_wd_kind5: bool,

    /// Upgrade tooling: the API base of the enclave staged in this node's FREE slot (the NEW of a
    /// Path-A upgrade), e.g. `https://localhost:9089/v1`. The cut preflight lets a landed withdrawal
    /// cross the cut only when this staged NEW can settle it. Default: the other slot port
    /// (9088 <-> 9089) of --enclave-url. Loopback only.
    #[arg(long)]
    log_staged_enclave_url: Option<String>,

    /// Seconds between reads of the enclave's bounded mark (price status).
    #[arg(long, default_value_t = 5, value_parser = clap::value_parser!(u64).range(1..))]
    mark_clamp_poll_secs: u64,

    /// Warn when the mark has been held back by its per-second bound for this many consecutive
    /// reads (repeated every as many reads while it lasts).
    #[arg(long, default_value_t = 6, value_parser = clap::value_parser!(u32).range(1..))]
    mark_clamp_alert_polls: u32,

    /// Persistent libp2p identity key path. Auto-generated on first run so
    /// the operator's peer_id is stable across restarts (required for any
    /// allowlist or forensic correlation).
    #[arg(long, default_value = "p2p_identity.key")]
    p2p_key_path: PathBuf,

    /// Operator priority for sequencer election (0=highest, 2=lowest)
    #[arg(long, default_value_t = 0)]
    priority: u8,

    /// PostgreSQL connection URL (optional — history disabled if not set).
    /// Prefer the `PERP_DATABASE_URL` environment variable (e.g. a systemd
    /// `EnvironmentFile=` with mode 0600): a password passed as a command-line
    /// argument is readable by every local user through the process list.
    #[arg(long, env = "PERP_DATABASE_URL", hide_env_values = true)]
    database_url: Option<String>,

    /// Path to signers config JSON for multisig withdrawals. The file must
    /// contain `{"signers": [...], "quorum": 2}` with each signer's
    /// enclave_url, address, session_key, compressed_pubkey, xrpl_address.
    /// If not set, withdrawals fall back to single-operator mode.
    #[arg(long)]
    signers_config: Option<PathBuf>,

    /// Operator roster file (`cluster_roster.vN.toml`) — authority model B. It is the SOURCE of
    /// the allowlist for EVERY admin listener: who may request which admin op. Its signature file
    /// `<roster>.sig` holds one SSHSIG per governance role (concatenated); at least the threshold
    /// of DISTINCT role keys COMPILED INTO this binary (`gov_authority`) must have signed. If unset, or the roster does not verify/load, every admin surface comes up
    /// FAIL-CLOSED (serves nothing) — never open. Replaces the old `signers_config.signers[]`
    /// allowlist source.
    #[arg(long)]
    operator_roster: Option<PathBuf>,

    /// DEPRECATED, not a trust root. Accepted so existing start scripts keep working: if given,
    /// the file must encode one of the compiled-in governance role keys, or the roster load
    /// REFUSES. The detached signature bundle is expected beside the roster as `<roster>.sig`.
    #[arg(long)]
    operator_pub: Option<PathBuf>,

    /// Where the operator-roster version HIGH-WATER is persisted: per cluster escrow, the highest
    /// roster version this node has accepted. A roster older than it is refused on every later
    /// start; the same version is accepted. Relative paths resolve against the working directory
    /// (the node's data dir, like `p2p_identity.key`). An unreadable or corrupt file makes the
    /// roster fail to load (admin surfaces fail closed); it is never reset silently.
    #[arg(long, default_value = "roster_version_high_water.json")]
    roster_high_water: PathBuf,

    /// Enable the Market Making Vault (automated liquidity provider).
    /// The vault deposits initial margin and continuously quotes bid/ask
    /// around the mark price on the CLOB.
    #[arg(long)]
    vault_mm: bool,

    /// Vault MM half-spread (fraction, e.g. 0.0025 = 0.25% each side).
    #[arg(long, default_value_t = 0.0025)]
    vault_mm_spread: f64,

    /// Vault MM order size per level (FP8 string).
    #[arg(long, default_value = "100.00000000")]
    vault_mm_size: String,

    /// Vault MM number of price levels per side.
    #[arg(long, default_value_t = 3)]
    vault_mm_levels: usize,

    /// O-M5: cap on aggregate vault inventory (XRP). Pauses quoting
    /// when gross inventory (MM) or |net delta| (DN) would exceed this.
    /// Guards against unbounded pyramiding on a one-sided sweep.
    #[arg(long, default_value_t = 50.0)]
    vault_mm_max_inventory: f64,

    /// Enable Delta Neutral vault (quotes both sides, biases to reduce net delta).
    #[arg(long)]
    vault_dn: bool,

    /// Path to shards.toml config. If not set, a single-shard router is
    /// created from --enclave-url with shard_id=0.
    #[arg(long)]
    shards_config: Option<PathBuf>,

    /// Local-only admin HTTP listener for the Path A re-DKG share-v2
    /// export driver. Accepts `POST /admin/path-a/share-export`. Must
    /// bind to a loopback address; remote bind is rejected at startup.
    /// Defaults to off — the admin surface only exists when set.
    #[arg(long)]
    admin_listen: Option<String>,

    /// Phase 2.1c-D — loopback admin listener for the DKG ceremony
    /// leader role. Accepts `POST /admin/dkg/start`. Same loopback-only
    /// constraint as `--admin-listen`. Set this on the operator who is
    /// initiating the DKG ceremony; followers don't need it.
    #[arg(long)]
    dkg_admin_listen: Option<String>,

    /// Phase 2.2-C/D — loopback admin listener for `SignerListSet`
    /// governance. Accepts `POST /admin/signerlist-bootstrap-rotate` (the
    /// one-time post-genesis rotation). Membership changes go through the
    /// β flow (seal epoch → project → confirm); the earlier
    /// `/admin/signerlist-update` route was removed. Same loopback-only constraint
    /// as `--admin-listen`. Only the operator initiating the change
    /// needs this; the others participate via the same libp2p signing
    /// relay that already serves withdrawals.
    #[arg(long)]
    signerlist_admin_listen: Option<String>,

    /// REQ-8 PRG-2 part 4/4 — loopback admin listener for the Path A
    /// migration ceremony driver. Accepts `POST /admin/migrate-state`.
    /// Only the operator initiating the migration needs this on; the
    /// other operators participate via libp2p signing-relay (same
    /// channel used by withdrawals + signerlist-update). Off by
    /// default; gated by --signers-config (delegation collection
    /// requires the local signer's pool key).
    #[arg(long)]
    migrate_admin_listen: Option<String>,

    /// β3.2b — loopback admin listener for the off-chain membership change.
    /// Accepts `POST /admin/membership-change`, which drives the whole β flow
    /// (collect off-chain quorum consent → seal epoch N+1 on every node → XRPL
    /// SignerListSet projection → per-node confirmation). Loopback-only; only
    /// the operator initiating the change needs it on. Gated by --signers-config
    /// (the local pool signer) AND --membership-node-urls.
    #[arg(long)]
    membership_admin_listen: Option<String>,

    /// β3.2b — comma-separated enclave admin base URLs of EVERY cluster node
    /// (e.g. `https://10.0.0.1:9089/v1,https://10.0.0.2:9089/v1,...`). The
    /// membership-change driver applies the single sealed `(statement, bundle)`
    /// (the (P) single-successor) + the projection confirmation on each of them.
    #[arg(long, value_delimiter = ',')]
    membership_node_urls: Vec<String>,
}

// ── Funding rate ────────────────────────────────────────────────

/// F-3: how often to TRIGGER funding. The enclave decides whether an interval is due (on the
/// attested clock) and the rate; a trigger inside the interval is refused (rc -121) and costs
/// nothing. Frequent triggers only make a due interval land promptly and let an outage catch up.
const FUNDING_TRIGGER_EVERY: Duration = Duration::from_secs(60);
const STATE_SAVE_INTERVAL: Duration = Duration::from_secs(300);

// ── Liquidation scanning ────────────────────────────────────────

async fn run_liquidation_scan(
    perp: &PerpClient,
    current_price: f64,
    ws_tx: &tokio::sync::broadcast::Sender<WsEvent>,
    db: &Option<db::Db>,
    events_tx: &tokio::sync::mpsc::Sender<p2p::StateEvent>,
) {
    let result = match perp.check_liquidations().await {
        Ok(r) => r,
        Err(e) => {
            warn!("liquidation scan failed: {:#}", e);
            return;
        }
    };

    let count = result["count"].as_u64().unwrap_or(0);
    if count == 0 {
        return;
    }

    warn!(count, "found liquidatable positions");

    if let Some(positions) = result["liquidatable"].as_array() {
        for pos in positions {
            let pos_id = match pos["position_id"].as_u64() {
                Some(id) => id,
                None => continue,
            };
            let user = pos["user_id"].as_str().unwrap_or("unknown");

            // F-2: no price from here — the enclave settles at its own signed mark. The price
            // reported below is the enclave's mark, read back for the event/record.
            let settled = match perp.price_status().await {
                Ok(st) => st["mark_price"]
                    .as_str()
                    .and_then(|s| s.parse::<f64>().ok())
                    .unwrap_or(current_price),
                Err(_) => current_price,
            };
            match perp.liquidate(pos_id).await {
                Ok(_) => {
                    info!(position_id = pos_id, user, "liquidated position");
                    let _ = ws_tx.send(WsEvent::Liquidation {
                        position_id: pos_id,
                        user_id: user.to_string(),
                        price: float_to_fp8_string(settled),
                    });
                    // Nudge the user's client to re-fetch positions.
                    let _ = ws_tx.send(WsEvent::PositionChanged {
                        user_id: user.to_string(),
                        reason: "liquidation".into(),
                    });
                    if let Some(db) = db {
                        db.insert_liquidation(pos_id, user, settled).await;
                    }
                    let _ = events_tx.try_send(p2p::StateEvent::Liquidation {
                        position_id: pos_id,
                        user_id: user.to_string(),
                        price: settled,
                    });
                }
                Err(e) => error!(position_id = pos_id, "liquidation failed: {:#}", e),
            }
        }
    }
}

/// F-3-R: drive a replicated funding interval / liquidation into THIS node's enclave, which
/// re-checks it against its own state. Runs in the background so a retry never blocks the event
/// stream. Retryable refusals (not due on our clock yet, our mark momentarily stale) are retried
/// with a delay; a refusal that means the enclaves DISAGREE is logged as a divergence alarm.
/// How a follower treats its enclave's refusal of a replicated event: retry later (not applicable
/// YET — not due on our clock, or our mark momentarily stale) or alarm (the enclaves disagree).
#[derive(Debug, PartialEq, Eq)]
enum ReplicaRefusal {
    Retry,
    Divergence,
}

fn classify_replica_refusal(msg: &str, liquidation: bool) -> ReplicaRefusal {
    let retryable = if liquidation {
        msg.contains("rc=-95")
    } else {
        msg.contains("rc=-121") || msg.contains("rc=-95")
    };
    if retryable {
        ReplicaRefusal::Retry
    } else {
        ReplicaRefusal::Divergence
    }
}

fn replicate_into_enclave(perp: &PerpClient, event: &p2p::StateEvent) {
    const RETRIES: u32 = 30;
    const BACKOFF: Duration = Duration::from_secs(20);
    match event {
        p2p::StateEvent::Funding {
            rate_raw,
            interval_start,
            ..
        } if *interval_start > 0 => {
            let (perp, start, rate) = (
                perp.clone(),
                *interval_start,
                crate::types::FP8(*rate_raw).to_string(),
            );
            tokio::spawn(async move {
                for attempt in 0..RETRIES {
                    match perp.apply_funding_replica(start, &rate).await {
                        Ok(r) => {
                            info!(interval_start = start, rate = %rate, status = %r["status"],
                                  "funding interval replicated into the local enclave");
                            return;
                        }
                        Err(e) => {
                            let msg = format!("{e:#}");
                            if classify_replica_refusal(&msg, false) == ReplicaRefusal::Retry {
                                tracing::debug!(
                                    attempt,
                                    interval_start = start,
                                    "funding replica not yet applicable here; retrying"
                                );
                                tokio::time::sleep(BACKOFF).await;
                                continue;
                            }
                            error!(interval_start = start, rate = %rate, metric = "funding_replica_divergence",
                                   "DIVERGENCE: the local enclave refused the leader's funding interval: {msg}");
                            return;
                        }
                    }
                }
                error!(
                    interval_start = start,
                    metric = "funding_replica_divergence",
                    "DIVERGENCE: funding interval still not applicable here after retries"
                );
            });
        }
        p2p::StateEvent::Liquidation { position_id, .. } => {
            let (perp, pos) = (perp.clone(), *position_id);
            tokio::spawn(async move {
                for attempt in 0..RETRIES {
                    match perp.liquidate(pos).await {
                        Ok(_) => {
                            info!(
                                position_id = pos,
                                "liquidation replicated into the local enclave (re-checked at our mark)"
                            );
                            return;
                        }
                        Err(e) => {
                            let msg = format!("{e:#}");
                            if classify_replica_refusal(&msg, true) == ReplicaRefusal::Retry {
                                tracing::debug!(
                                    attempt,
                                    position_id = pos,
                                    "our mark is stale; retrying the replicated liquidation"
                                );
                                tokio::time::sleep(BACKOFF).await;
                                continue;
                            }
                            error!(position_id = pos, metric = "liquidation_replica_divergence",
                                   "DIVERGENCE: the local enclave refused the leader's liquidation: {msg}");
                            return;
                        }
                    }
                }
                error!(
                    position_id = pos,
                    metric = "liquidation_replica_divergence",
                    "DIVERGENCE: replicated liquidation still refused after retries (stale mark)"
                );
            });
        }
        _ => {}
    }
}

// ── Main ────────────────────────────────────────────────────────

/// A 32-byte hex CLI argument (an optional 0x prefix).
/// The governance authority a gov CLI command checks against: the one baked into this binary,
/// or — TEST-ONLY, for a test measurement — the role keys given with `--expect-gov-pub` (repeat
/// per role) and `--expect-gov-threshold` (default: the smallest strict majority).
fn gov_authority_arg(
    pubs: &[String],
    threshold: Option<usize>,
) -> Result<gov_authority::GovAuthority> {
    if pubs.is_empty() {
        anyhow::ensure!(
            threshold.is_none(),
            "--expect-gov-threshold needs --expect-gov-pub (the baked authority has its own)"
        );
        return Ok(gov_authority::GovAuthority::baked());
    }
    let roles = pubs
        .iter()
        .map(|h| hex32_arg("--expect-gov-pub", h))
        .collect::<Result<Vec<_>>>()?;
    let k = threshold.unwrap_or_else(|| gov_authority::GovAuthority::majority(roles.len()));
    gov_authority::GovAuthority::new(roles, k)
}

/// After a role signed: say WHICH role it was, and optionally write the role signature file that
/// `gov-combine-sigs` reads.
fn report_role_sig(
    key_pem: &str,
    authority: &gov_authority::GovAuthority,
    digest: [u8; 32],
    sig: [u8; 64],
    sig_out: Option<&std::path::Path>,
) -> Result<()> {
    let role_pub = sign_descriptor::role_pub_of_key(key_pem)?;
    let role = authority
        .role_of(&role_pub)
        .context("the signing key is not a governance role")?;
    println!(
        "signed as role:      {} of {} (threshold {}), key {}",
        role + 1,
        authority.roles().len(),
        authority.threshold(),
        hex::encode(role_pub)
    );
    if let Some(path) = sig_out {
        let rs = gov_authority::RoleSig {
            role_pub,
            digest,
            sig,
        };
        std::fs::write(path, rs.render())
            .with_context(|| format!("cannot write {}", path.display()))?;
        println!("role signature file: {}", path.display());
    }
    Ok(())
}

fn hex32_arg(name: &str, h: &str) -> Result<[u8; 32]> {
    let b =
        hex::decode(h.trim_start_matches("0x")).with_context(|| format!("{name} must be hex"))?;
    b.try_into()
        .map_err(|_| anyhow::anyhow!("{name} must be 32 bytes"))
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    // Before anything can make a TLS connection. rustls 0.23 refuses to choose when several
    // crypto providers are compiled in, and this graph has two; the first wss:// handshake
    // panicked rather than erroring. Explicit here so a dependency bump cannot change it.
    attested_clock::install_tls_provider();

    let cli = Cli::parse();

    match cli.command {
        Some(Command::NodeBootstrap {
            enclave_url,
            name,
            output,
            publish_domain,
            xrpl_url,
            faucet_url,
        }) => {
            return cli_tools::node_bootstrap(
                &enclave_url,
                &name,
                output.as_deref(),
                publish_domain,
                xrpl_url.as_deref(),
                faucet_url.as_deref(),
            )
            .await;
        }
        Some(Command::EscrowSetup {
            xrpl_url,
            signers_config,
            escrow_seed,
            escrow_seed_file,
            escrow_address,
            disable_master,
        }) => {
            let seed = cli_tools::resolve_seed(
                escrow_seed.as_deref(),
                escrow_seed_file.as_deref(),
                "escrow-seed",
            )?;
            return cli_tools::escrow_setup(
                &xrpl_url,
                &signers_config,
                &seed,
                escrow_address.as_deref(),
                disable_master,
            )
            .await;
        }
        Some(Command::SignRequest {
            seed,
            seed_file,
            method,
            url,
            body,
        }) => {
            // Reuses resolve_escrow_seed, which warns on an argv seed and on a seed file
            // that is not 0600 — rather than a second copy of that policy here.
            let s = cli_tools::resolve_seed(seed.as_deref(), seed_file.as_deref(), "seed")?;
            return cli_tools::sign_request(&s, &method, &url, body.as_deref()).await;
        }
        Some(Command::Withdraw {
            api,
            seed,
            seed_file,
            amount,
            destination,
            destination_tag,
            escrow,
            xrpl_url,
            valid_ledgers,
            nonce,
        }) => {
            let seed = cli_tools::resolve_seed(seed.as_deref(), seed_file.as_deref(), "seed")?;
            return cli_tools::cli_withdraw(
                &api,
                &seed,
                &amount,
                &destination,
                destination_tag,
                &escrow,
                &xrpl_url,
                valid_ledgers,
                nonce,
            )
            .await;
        }
        Some(Command::SignDepositBinding {
            seed,
            seed_file,
            escrow,
            sender,
            dest_tag,
            probe_tx_hash,
            expiry,
            valid_secs,
        }) => {
            let seed = cli_tools::resolve_seed(seed.as_deref(), seed_file.as_deref(), "seed")?;
            return cli_tools::cli_sign_deposit_binding(
                &seed,
                &escrow,
                sender.as_deref(),
                dest_tag,
                &probe_tx_hash,
                expiry,
                valid_secs,
            );
        }
        Some(Command::Balance {
            api,
            seed,
            seed_file,
        }) => {
            let seed = cli_tools::resolve_seed(seed.as_deref(), seed_file.as_deref(), "seed")?;
            return cli_tools::cli_balance(&api, &seed).await;
        }
        Some(Command::PriceHealth { enclave_url }) => {
            return price_feed::cli_price_health(&enclave_url).await;
        }
        Some(Command::UpgradeCorpusCeremony {
            old_url,
            new_url,
            mrenclave_new,
            escrow,
            signers,
            skip_genesis,
            stop_after_genesis,
            genesis_gov_key,
        }) => {
            return cli_upgrade_corpus_ceremony(
                &old_url,
                &new_url,
                &mrenclave_new,
                &escrow,
                &signers,
                skip_genesis,
                stop_after_genesis,
                genesis_gov_key,
            )
            .await;
        }
        Some(Command::ConfigInit {
            entries,
            escrow_address,
            quorum,
            output,
        }) => {
            return cli_tools::config_init(&entries, &escrow_address, quorum, &output).await;
        }
        Some(Command::PublishDomain {
            enclave_url,
            node_entry,
            xrpl_url,
            faucet_url,
        }) => {
            return cli_tools::publish_domain(
                &enclave_url,
                &node_entry,
                &xrpl_url,
                faucet_url.as_deref(),
            )
            .await;
        }
        Some(Command::NodeConfigApply {
            xrpl_url,
            escrow_address,
            node_entry,
            output,
        }) => {
            let default_output = PathBuf::from(format!(
                "{}/perp/signers_config.json",
                std::env::var("HOME").context("HOME not set")?
            ));
            let out = output.unwrap_or(default_output);
            return cli_tools::node_config_apply(&xrpl_url, &escrow_address, &node_entry, &out)
                .await;
        }
        Some(Command::EscrowInit {
            xrpl_url,
            signers,
            quorum,
            seed_file,
            faucet_url,
        }) => {
            let parsed_signers: Vec<(String, String)> = signers
                .iter()
                .map(|s| {
                    let (n, a) = s
                        .split_once('=')
                        .with_context(|| format!("--signer expects name=raddress, got {s:?}"))?;
                    Ok((n.trim().to_string(), a.trim().to_string()))
                })
                .collect::<Result<Vec<_>>>()?;
            let default_seed_path = PathBuf::from(format!(
                "{}/.secrets/perp-dex-xrpl/escrow-testnet.json",
                std::env::var("HOME").context("HOME not set")?
            ));
            let seed_path = seed_file.unwrap_or(default_seed_path);
            return cli_tools::escrow_init(
                &xrpl_url,
                &parsed_signers,
                quorum,
                &seed_path,
                faucet_url.as_deref(),
            )
            .await;
        }
        Some(Command::SignerlistSealInitial {
            xrpl_url,
            seed_file,
            enclave_url,
            expect_escrow,
        }) => {
            let default_seed_path = PathBuf::from(format!(
                "{}/.secrets/perp-dex-xrpl/escrow-testnet.json",
                std::env::var("HOME").context("HOME not set")?
            ));
            let seed_path = seed_file.unwrap_or(default_seed_path);
            return cli_tools::signerlist_seal_initial(
                &xrpl_url,
                &seed_path,
                &enclave_url,
                &expect_escrow,
            )
            .await;
        }
        Some(Command::RevokeSessionKey {
            enclave_url,
            address,
            key_file,
            in_use_dir,
            save_new,
        }) => {
            return session_key_revoke::revoke_session_key(
                &enclave_url,
                &address,
                &key_file,
                &in_use_dir,
                save_new.as_ref(),
            )
            .await;
        }
        Some(Command::SignDescriptorDigest {
            key_file,
            op,
            escrow,
            proposed_epoch,
            prev_epoch_hash,
            signers,
            quorum,
            new_member_mrenclave,
            expect_gov_pub,
            expect_gov_threshold,
            sig_out,
        }) => {
            let op_code = match op.to_ascii_lowercase().as_str() {
                "add" => membership_coordinator::MEMBERSHIP_DESC_OP_ADD,
                "remove" => membership_coordinator::MEMBERSHIP_DESC_OP_REMOVE,
                "set" => membership_coordinator::MEMBERSHIP_DESC_OP_SET,
                other => anyhow::bail!("--op must be add|remove|set, got {other:?}"),
            };
            let escrow_id = xrpl_signer::decode_xrpl_address(&escrow)
                .context("--escrow must be a valid XRPL r-address")?;
            let prev = {
                let b = hex::decode(prev_epoch_hash.trim_start_matches("0x"))
                    .context("--prev-epoch-hash must be hex")?;
                anyhow::ensure!(b.len() == 32, "--prev-epoch-hash must be 32 bytes");
                let mut a = [0u8; 32];
                a.copy_from_slice(&b);
                a
            };
            let member = {
                let mut a = [0u8; 32];
                if let Some(h) = new_member_mrenclave.as_ref() {
                    let b = hex::decode(h.trim_start_matches("0x"))
                        .context("--new-member-mrenclave must be hex")?;
                    anyhow::ensure!(b.len() == 32, "--new-member-mrenclave must be 32 bytes");
                    a.copy_from_slice(&b);
                }
                a
            };
            if op_code == membership_coordinator::MEMBERSHIP_DESC_OP_ADD && member == [0u8; 32] {
                anyhow::bail!("--op add requires a non-zero --new-member-mrenclave");
            }
            let mut entries = Vec::with_capacity(signers.len());
            for r in &signers {
                entries.push(membership_canonical::SignerEntry {
                    account_id: xrpl_signer::decode_xrpl_address(r)
                        .with_context(|| format!("--signer {r:?} is not a valid r-address"))?,
                    weight: 1,
                });
            }
            let key_pem = std::fs::read_to_string(&key_file)
                .with_context(|| format!("cannot read governance key {}", key_file.display()))?;
            let authority = gov_authority_arg(&expect_gov_pub, expect_gov_threshold)?;
            let (digest, sig) = sign_descriptor::sign_descriptor(
                &key_pem,
                op_code,
                &escrow_id,
                proposed_epoch,
                &prev,
                &entries,
                quorum,
                &member,
                &authority,
            )?;
            println!("descriptor_digest: {}", hex::encode(digest));
            println!("descriptor_sigs:   {}", hex::encode(sig));
            report_role_sig(&key_pem, &authority, digest, sig, sig_out.as_deref())?;
            println!();
            println!("Paste `descriptor_sigs` (and op / new_member_mrenclave) into the");
            println!(
                "/admin/membership-change request — once `gov-combine-sigs` has assembled the"
            );
            println!("threshold of distinct role signatures into one bundle.");
            return Ok(());
        }
        Some(Command::SignUnlPolicyDescriptor {
            key_file,
            escrow,
            proposed_epoch,
            prev_unl_hash,
            pinned_ledger_seq,
            quorum_num,
            quorum_den,
            governing_mrenclave,
            membership_epoch_digest,
            expect_gov_pub,
            expect_gov_threshold,
            sig_out,
        }) => {
            let hex32 = |name: &str, h: &str| -> Result<[u8; 32]> {
                let b = hex::decode(h.trim_start_matches("0x"))
                    .with_context(|| format!("{name} must be hex"))?;
                anyhow::ensure!(b.len() == 32, "{name} must be 32 bytes");
                let mut a = [0u8; 32];
                a.copy_from_slice(&b);
                Ok(a)
            };
            anyhow::ensure!(
                unl_policy::quorum_floor_ok(quorum_num, quorum_den),
                "refusing to sign {quorum_num}/{quorum_den}: below the 80% floor"
            );
            let escrow_id = xrpl_signer::decode_xrpl_address(&escrow)
                .context("--escrow must be a valid XRPL r-address")?;
            let policy = unl_policy::UnlPolicyOp {
                unl_epoch: proposed_epoch,
                prev_unl_hash: hex32("--prev-unl-hash", &prev_unl_hash)?,
                pinned_ledger_seq,
                quorum_num,
                quorum_den,
            };
            let gen = mrenclave_governance::GovContext {
                governing_mrenclave: hex32("--governing-mrenclave", &governing_mrenclave)?,
                membership_epoch_digest: hex32(
                    "--membership-epoch-digest",
                    &membership_epoch_digest,
                )?,
            };
            let authority = gov_authority_arg(&expect_gov_pub, expect_gov_threshold)?;
            let key_pem = std::fs::read_to_string(&key_file)
                .with_context(|| format!("cannot read governance key {}", key_file.display()))?;
            let (digest, sig) = sign_descriptor::sign_unl_policy_descriptor(
                &key_pem, &escrow_id, &policy, &gen, &authority,
            )?;
            println!("escrow:                  {escrow}");
            println!("proposed unl epoch:      {proposed_epoch}");
            println!(
                "prev unl hash:           {}",
                hex::encode(policy.prev_unl_hash)
            );
            println!("freshness anchor:        {pinned_ledger_seq}");
            println!("spv quorum:              {quorum_num}/{quorum_den}");
            println!(
                "governing mrenclave:     {}",
                hex::encode(gen.governing_mrenclave)
            );
            println!(
                "membership epoch digest: {}",
                hex::encode(gen.membership_epoch_digest)
            );
            println!("descriptor_digest:   {}", hex::encode(digest));
            println!("descriptor_sigs_hex: {}", hex::encode(sig));
            report_role_sig(&key_pem, &authority, digest, sig, sig_out.as_deref())?;
            return Ok(());
        }
        Some(Command::SignLogUnlPolicyDescriptor {
            key_file,
            escrow,
            proposed_epoch,
            prev_hash,
            pinned_ledger_seq,
            quorum_num,
            quorum_den,
            governing_mrenclave,
            membership_epoch_digest,
            expect_gov_pub,
            expect_gov_threshold,
            sig_out,
        }) => {
            anyhow::ensure!(
                quorum_num <= quorum_den && unl_policy::quorum_floor_ok(quorum_num, quorum_den),
                "refusing to sign {quorum_num}/{quorum_den}: below the 80% floor or above 1"
            );
            let escrow_id = xrpl_signer::decode_xrpl_address(&escrow)
                .context("--escrow must be a valid XRPL r-address")?;
            let policy = log_entry::UnlPolicy {
                epoch: proposed_epoch,
                prev_hash: hex32_arg("--prev-hash", &prev_hash)?,
                pinned_ledger_seq,
                quorum_num,
                quorum_den,
            };
            let gen = mrenclave_governance::GovContext {
                governing_mrenclave: hex32_arg("--governing-mrenclave", &governing_mrenclave)?,
                membership_epoch_digest: hex32_arg(
                    "--membership-epoch-digest",
                    &membership_epoch_digest,
                )?,
            };
            let authority = gov_authority_arg(&expect_gov_pub, expect_gov_threshold)?;
            let key_pem = std::fs::read_to_string(&key_file)
                .with_context(|| format!("cannot read governance key {}", key_file.display()))?;
            let (digest, sig) = sign_descriptor::sign_log_unl_policy_descriptor(
                &key_pem, &escrow_id, &policy, &gen, &authority,
            )?;
            println!("escrow:                  {escrow}");
            println!("domain:                  log (PERP_UNL_LOG_POLICY_GOV_DESCRIPTOR_v1)");
            println!("proposed epoch:          {proposed_epoch}");
            println!("prev hash:               {}", hex::encode(policy.prev_hash));
            println!("freshness anchor:        {pinned_ledger_seq}");
            println!("spv quorum:              {quorum_num}/{quorum_den}");
            println!(
                "governing mrenclave:     {}",
                hex::encode(gen.governing_mrenclave)
            );
            println!(
                "membership epoch digest: {}",
                hex::encode(gen.membership_epoch_digest)
            );
            println!("descriptor_digest:   {}", hex::encode(digest));
            println!("descriptor_sigs_hex: {}", hex::encode(sig));
            report_role_sig(&key_pem, &authority, digest, sig, sig_out.as_deref())?;
            return Ok(());
        }
        Some(Command::SignLogGenesisDescriptor {
            key_file,
            escrow,
            pinned_ledger_seq,
            quorum_num,
            quorum_den,
            publisher_mask,
            restrict_seq,
            governing_mrenclave,
            membership_epoch_digest,
            expect_gov_pub,
            expect_gov_threshold,
            sig_out,
        }) => {
            let gen = mrenclave_governance::GovContext {
                governing_mrenclave: hex32_arg("--governing-mrenclave", &governing_mrenclave)?,
                membership_epoch_digest: hex32_arg(
                    "--membership-epoch-digest",
                    &membership_epoch_digest,
                )?,
            };
            let authority = gov_authority_arg(&expect_gov_pub, expect_gov_threshold)?;
            let g = log_genesis::Genesis {
                escrow: xrpl_signer::decode_xrpl_address(&escrow)
                    .context("--escrow must be a valid XRPL r-address")?,
                pinned_ledger_seq,
                quorum_num,
                quorum_den,
                publisher_mask,
                restrict_seq,
            };
            let key_pem = std::fs::read_to_string(&key_file)
                .with_context(|| format!("cannot read governance key {}", key_file.display()))?;
            let (digest, sig) =
                sign_descriptor::sign_log_genesis_descriptor(&key_pem, &g, &gen, &authority)?;
            println!("escrow:                  {escrow}");
            println!("pinned ledger:           {pinned_ledger_seq}");
            println!("spv quorum:              {quorum_num}/{quorum_den}");
            println!("publisher mask / seq:    {publisher_mask} / {restrict_seq}");
            println!(
                "governing mrenclave:     {}",
                hex::encode(gen.governing_mrenclave)
            );
            println!(
                "membership epoch digest: {}",
                hex::encode(gen.membership_epoch_digest)
            );
            println!("descriptor_digest:   {}", hex::encode(digest));
            println!("descriptor_hex:      {}", hex::encode(g.wire()));
            println!("descriptor_sigs_hex: {}", hex::encode(sig));
            report_role_sig(&key_pem, &authority, digest, sig, sig_out.as_deref())?;
            return Ok(());
        }
        Some(Command::LogGenesis {
            enclave_url,
            descriptor,
            gov_sigs,
            expect_mrenclave,
            expect_membership_epoch_digest,
            expect_gov_pub,
            expect_gov_threshold,
        }) => {
            let gen = mrenclave_governance::GovContext {
                governing_mrenclave: hex32_arg("--expect-mrenclave", &expect_mrenclave)?,
                membership_epoch_digest: hex32_arg(
                    "--expect-membership-epoch-digest",
                    &expect_membership_epoch_digest,
                )?,
            };
            let authority = gov_authority_arg(&expect_gov_pub, expect_gov_threshold)?;
            let desc = hex::decode(descriptor.trim_start_matches("0x"))
                .context("--descriptor must be hex")?;
            let sigs =
                hex::decode(gov_sigs.trim_start_matches("0x")).context("--gov-sigs must be hex")?;
            // `authority` is the role set the descriptor must satisfy (>= threshold distinct roles).
            let client = log_client::LogClient::new(&enclave_url)?;
            let r = log_genesis::seed(&client, &desc, &sigs, &gen, &authority).await?;
            println!("log genesis: seeded (seq 0)");
            println!("chain_hash: {}", hex::encode(r.chain_hash));
            println!("view:       {}", hex::encode(r.view));
            println!(
                "every member must print the same two lines; the running node rejoins once a quorum is seeded"
            );
            return Ok(());
        }
        Some(Command::GovCombineSigs {
            sig_files,
            expect_digest,
            expect_gov_pub,
            expect_gov_threshold,
            out,
        }) => {
            let authority = gov_authority_arg(&expect_gov_pub, expect_gov_threshold)?;
            let expect = expect_digest
                .as_deref()
                .map(|h| hex32_arg("--expect-digest", h))
                .transpose()?;
            let mut parts = Vec::with_capacity(sig_files.len());
            for f in &sig_files {
                let text = std::fs::read_to_string(f)
                    .with_context(|| format!("cannot read {}", f.display()))?;
                parts.push(
                    gov_authority::RoleSig::parse(&text)
                        .with_context(|| format!("{}", f.display()))?,
                );
            }
            let (digest, bundle, roles) =
                gov_authority::combine(&authority, expect.as_ref(), &parts)?;
            println!("descriptor_digest:   {}", hex::encode(digest));
            println!(
                "roles:               {} of {} (threshold {})",
                roles
                    .iter()
                    .map(|r| (r + 1).to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
                authority.roles().len(),
                authority.threshold()
            );
            println!("descriptor_sigs_hex: {}", hex::encode(&bundle));
            if let Some(o) = out {
                std::fs::write(&o, format!("{}\n", hex::encode(&bundle)))
                    .with_context(|| format!("cannot write {}", o.display()))?;
            }
            return Ok(());
        }
        Some(Command::SignEscrowPostureClearDescriptor {
            key_file,
            escrow,
            clear_epoch,
            bad_ledger,
            bad_reasons,
            governing_mrenclave,
            membership_epoch_digest,
            expect_gov_pub,
            expect_gov_threshold,
            sig_out,
        }) => {
            let escrow_id = xrpl_signer::decode_xrpl_address(&escrow)
                .context("--escrow must be a valid XRPL r-address")?;
            let gen = mrenclave_governance::GovContext {
                governing_mrenclave: hex32_arg("--governing-mrenclave", &governing_mrenclave)?,
                membership_epoch_digest: hex32_arg(
                    "--membership-epoch-digest",
                    &membership_epoch_digest,
                )?,
            };
            let authority = gov_authority_arg(&expect_gov_pub, expect_gov_threshold)?;
            let key_pem = std::fs::read_to_string(&key_file)
                .with_context(|| format!("cannot read governance key {}", key_file.display()))?;
            let (digest, sig) = sign_descriptor::sign_escrow_posture_clear_descriptor(
                &key_pem,
                &escrow_id,
                clear_epoch,
                bad_ledger,
                bad_reasons,
                &gen,
                &authority,
            )?;
            println!("authorizing a node to resume withdrawals after a NOT-OK escrow posture");
            println!("escrow:                  {escrow}");
            println!("clear epoch:             {clear_epoch}");
            println!("not-OK at ledger:        {bad_ledger}");
            println!(
                "not-OK reasons:          {bad_reasons} (1 master key enabled, 2 regular key, 4 signer list differs)"
            );
            println!(
                "governing mrenclave:     {}",
                hex::encode(gen.governing_mrenclave)
            );
            println!(
                "membership epoch digest: {}",
                hex::encode(gen.membership_epoch_digest)
            );
            println!("descriptor_digest:   {}", hex::encode(digest));
            println!("descriptor_sigs_hex: {}", hex::encode(sig));
            report_role_sig(&key_pem, &authority, digest, sig, sig_out.as_deref())?;
            println!();
            println!("Only sign after the escrow is confirmed back under the signer set: the node");
            println!("still waits for a fresh OK proof before it co-signs again.");
            return Ok(());
        }
        Some(Command::EscrowPostureClear {
            enclave_url,
            clear_epoch,
            gov_sigs_hex,
        }) => {
            let sigs = hex::decode(gov_sigs_hex.trim().trim_start_matches("0x"))
                .context("--gov-sigs-hex must be hex")?;
            anyhow::ensure!(
                !sigs.is_empty() && sigs.len() % 64 == 0,
                "--gov-sigs-hex must be 64 bytes per role"
            );
            let perp = PerpClient::new(&enclave_url)?;
            let r = perp.escrow_posture_clear(clear_epoch, &sigs).await?;
            println!("{r}");
            let st = perp.escrow_posture_status().await?;
            println!("{st}");
            return Ok(());
        }
        Some(Command::SignJoinTicket {
            key_file,
            request,
            expect_gov_pub,
            expect_gov_threshold,
            sig_out,
        }) => {
            let raw = std::fs::read_to_string(&request)
                .with_context(|| format!("cannot read {}", request.display()))?;
            let req: join_ticket::JoinTicketRequest =
                serde_json::from_str(&raw).context("the request is not a join ticket request")?;
            let authority = gov_authority_arg(&expect_gov_pub, expect_gov_threshold)?;
            let key_pem = std::fs::read_to_string(&key_file)
                .with_context(|| format!("cannot read governance key {}", key_file.display()))?;
            let (digest, sig) = sign_descriptor::sign_join_ticket(&key_pem, &req, &authority)?;
            join_ticket::print_request(&req, &digest);
            println!("descriptor_sigs_hex: {}", hex::encode(sig));
            report_role_sig(&key_pem, &authority, digest, sig, sig_out.as_deref())?;
            println!();
            println!(
                "Combine the role signatures with `gov-combine-sigs`, then on the joining node:"
            );
            println!(
                "  join-ticket-supply --admin <socket> --authority-epoch {} --join-nonce {} \\",
                req.authority_epoch, req.join_nonce
            );
            println!("    --descriptor-sigs <descriptor_sigs_hex>");
            return Ok(());
        }
        Some(Command::JoinTicketPending { admin }) => {
            return join_ticket::cli_pending(&admin).await;
        }
        Some(Command::JoinTicketSupply {
            admin,
            authority_epoch,
            join_nonce,
            descriptor_sigs,
        }) => {
            return join_ticket::cli_supply(
                &admin,
                &join_ticket::JoinTicketSupply {
                    authority_epoch,
                    join_nonce,
                    descriptor_sigs,
                },
            )
            .await;
        }
        Some(Command::SignPathaMigrateDescriptor {
            key_file,
            escrow,
            mrenclave_old,
            mrenclave_new,
            expect_gov_pub,
            expect_gov_threshold,
            sig_out,
        }) => {
            let old = hex32_arg("--mrenclave-old", &mrenclave_old)?;
            let new = hex32_arg("--mrenclave-new", &mrenclave_new)?;
            let escrow_id = xrpl_signer::decode_xrpl_address(&escrow)
                .context("--escrow must be a valid XRPL r-address")?;
            let authority = gov_authority_arg(&expect_gov_pub, expect_gov_threshold)?;
            let key_pem = std::fs::read_to_string(&key_file)
                .with_context(|| format!("cannot read governance key {}", key_file.display()))?;
            let (digest, sig) = sign_descriptor::sign_patha_migrate_descriptor(
                &key_pem, &escrow_id, &old, &new, &authority,
            )?;
            // What is being authorized, in full: the owner reads these, never a bare digest.
            println!("authorizing a state migration (enclave upgrade)");
            println!("escrow:              {escrow}");
            println!("from (old) enclave:  {}", hex::encode(old));
            println!("to (new) enclave:    {}", hex::encode(new));
            println!("descriptor_digest:   {}", hex::encode(digest));
            println!("descriptor_sigs_hex: {}", hex::encode(sig));
            report_role_sig(&key_pem, &authority, digest, sig, sig_out.as_deref())?;
            println!();
            println!("Pass the bundle from `gov-combine-sigs` as migration_gov_sigs_hex in the");
            println!("/admin/path-a/migrate-state request (dry run and real run alike).");
            return Ok(());
        }
        Some(Command::SignMrenclaveGovernDescriptor {
            key_file,
            op,
            mrenclave,
            escrow,
            proposed_epoch,
            prev_allowlist_hash,
            governing_mrenclave,
            membership_epoch_digest,
            expect_gov_pub,
            expect_gov_threshold,
            sig_out,
        }) => {
            let op_code = match op.to_ascii_lowercase().as_str() {
                "add" => mrenclave_governance::OP_ADD,
                "remove" => mrenclave_governance::OP_REMOVE,
                other => anyhow::bail!("--op must be add|remove, got {other:?}"),
            };
            let hex32 = |name: &str, h: &str| -> Result<[u8; 32]> {
                let b = hex::decode(h.trim_start_matches("0x"))
                    .with_context(|| format!("{name} must be hex"))?;
                anyhow::ensure!(b.len() == 32, "{name} must be 32 bytes");
                let mut a = [0u8; 32];
                a.copy_from_slice(&b);
                Ok(a)
            };
            let mre = hex32("--mrenclave", &mrenclave)?;
            let prev = hex32("--prev-allowlist-hash", &prev_allowlist_hash)?;
            let gen = mrenclave_governance::GovContext {
                governing_mrenclave: hex32("--governing-mrenclave", &governing_mrenclave)?,
                membership_epoch_digest: hex32(
                    "--membership-epoch-digest",
                    &membership_epoch_digest,
                )?,
            };
            let escrow_id = xrpl_signer::decode_xrpl_address(&escrow)
                .context("--escrow must be a valid XRPL r-address")?;
            let authority = gov_authority_arg(&expect_gov_pub, expect_gov_threshold)?;
            let key_pem = std::fs::read_to_string(&key_file)
                .with_context(|| format!("cannot read governance key {}", key_file.display()))?;
            let gov_op = mrenclave_governance::GovernanceOp {
                op: op_code,
                mrenclave: mre,
                escrow: escrow_id,
                proposed_epoch,
                prev_allowlist_hash: prev,
            };
            let (digest, sig) = sign_descriptor::sign_mrenclave_govern_descriptor(
                &key_pem, &gov_op, &gen, &authority,
            )?;
            // What is being authorized, printed in full before the signature is used: the owner
            // reads these, never a bare digest.
            println!("op:                      {}", op.to_ascii_lowercase());
            println!("target mrenclave:        {}", hex::encode(mre));
            println!("escrow:                  {escrow}");
            println!("proposed allowlist epoch:{proposed_epoch}");
            println!("prev allowlist hash:     {}", hex::encode(prev));
            println!(
                "governing mrenclave:     {}",
                hex::encode(gen.governing_mrenclave)
            );
            println!(
                "membership epoch digest: {}",
                hex::encode(gen.membership_epoch_digest)
            );
            println!("descriptor_digest:   {}", hex::encode(digest));
            println!("descriptor_sigs_hex: {}", hex::encode(sig));
            report_role_sig(&key_pem, &authority, digest, sig, sig_out.as_deref())?;
            println!();
            println!("Pass the bundle from `gov-combine-sigs` (the threshold of distinct role");
            println!("signatures) as descriptor_sigs_hex in the /admin/mrenclave-govern request.");
            return Ok(());
        }
        Some(Command::SignerlistBootstrapRotate {
            admin_url,
            dry_run,
            seed_file,
            no_update_seed_file,
        }) => {
            let default_seed_path = PathBuf::from(format!(
                "{}/.secrets/perp-dex-xrpl/escrow-testnet.json",
                std::env::var("HOME").context("HOME not set")?
            ));
            let seed_path = seed_file.unwrap_or(default_seed_path);
            return cli_tools::signerlist_bootstrap_rotate(
                &admin_url,
                dry_run,
                if no_update_seed_file {
                    None
                } else {
                    Some(&seed_path)
                },
            )
            .await;
        }
        Some(Command::NodeDeploy {
            orchestrator,
            enclave_dist,
            side_by_side,
        }) => {
            let manifest = enclave_dist.join("build-manifest.txt");
            let artefacts = node_deploy::LocalArtefactSet {
                orchestrator,
                enclave_signed_so: enclave_dist.join("enclave.signed.so"),
                perp_dex_server: enclave_dist.join("perp-dex-server"),
                build_manifest: manifest.exists().then_some(manifest),
            };
            if side_by_side {
                let result = node_deploy::deploy_local_side_by_side(&artefacts).await?;
                println!("Side-by-side deploy complete:");
                println!("  mrenclave_new: {}", result.mrenclave_new);
                println!("  deploy_dir:    {}", result.deploy_dir.display());
                println!("  unit:          {}", result.unit);
                println!("  port:          {}", result.port);
                println!();
                println!("OLD enclave (port 9088) is UNTOUCHED. Next step:");
                println!(
                    "  Run `POST /admin/migrate-state` on OLD orchestrator (REQ-8 commit 11) \
                          to drive the migration ceremony."
                );
            } else {
                let result = node_deploy::deploy_local(&artefacts).await?;
                println!("Node deploy complete:");
                println!("  mrenclave:     {}", result.mrenclave);
                println!("  backup_suffix: {}", result.backup_suffix);
            }
            return Ok(());
        }
        Some(Command::ArmSpvDepositBoundary { enclave_url }) => {
            return deposit_spv::cli_arm_spv_deposit_boundary(&enclave_url).await;
        }
        Some(Command::LogQuiesce { admin }) => {
            return log_quiesce::cli(&admin, log_quiesce::Op::Quiesce).await;
        }
        Some(Command::LogResume { admin }) => {
            return log_quiesce::cli(&admin, log_quiesce::Op::Resume).await;
        }
        Some(Command::SigningApprove {
            admin,
            kind,
            mrenclave_new,
            ceremony_nonce,
            op,
            mrenclave,
            proposed_epoch,
            prev_allowlist_hash,
            ttl_secs,
        }) => {
            let r = signing_approvals::ApproveReq {
                kind,
                mrenclave_new,
                ceremony_nonce,
                op,
                mrenclave,
                proposed_epoch,
                prev_allowlist_hash,
                ttl_secs,
            };
            return signing_approvals::cli_approve(&admin, &r).await;
        }
        Some(Command::SigningPending { admin }) => {
            return signing_approvals::cli_pending(&admin).await;
        }
        Some(Command::LogProposalsDrop { admin, blob_sha256 }) => {
            return log_propose::cli_drop(&admin, blob_sha256.as_deref()).await;
        }
        Some(Command::LogCutPreflight {
            members,
            max_age_secs,
        }) => {
            let code = log_cut::cli_preflight(&members, max_age_secs.saturating_mul(1000)).await;
            std::process::exit(code);
        }
        Some(Command::LogAllowlistCheck {
            members,
            expect_epoch,
        }) => {
            let code = log_cut::cli_allowlist_check(&members, expect_epoch).await;
            std::process::exit(code);
        }
        Some(Command::LogAllowlistBuild {
            admin,
            op,
            mrenclave,
        }) => {
            return log_allowlist::cli_build(&admin, &op, &mrenclave).await;
        }
        Some(Command::LogAllowlistPropose {
            admin,
            op,
            mrenclave,
            proposed_epoch,
            prev_allowlist_hash,
            descriptor_sigs_file,
        }) => {
            return log_allowlist::cli_propose(
                &admin,
                &op,
                &mrenclave,
                proposed_epoch,
                &prev_allowlist_hash,
                &descriptor_sigs_file,
            )
            .await;
        }
        Some(Command::MigratePreflight { accounts_dir }) => {
            // Read-only static-sufficiency gate. Renders the table (both
            // outcomes) inside assess_and_gate; exits non-zero on any breach so
            // the operator flow cannot proceed past a state that cannot migrate.
            match path_a_capacity::assess_and_gate(&accounts_dir) {
                Ok(_) => return Ok(()),
                Err(_) => std::process::exit(1),
            }
        }
        Some(Command::OperatorAdd {
            enclave_url,
            name,
            config,
            xrpl_url,
            escrow_seed,
            escrow_seed_file,
        }) => {
            // O-L3: resolve seed from --escrow-seed-file when provided.
            // Both flags are optional for operator_add (xrpl_url may be
            // unset, in which case no seed is needed); only validate
            // when at least one was given.
            let seed = if escrow_seed.is_some() || escrow_seed_file.is_some() {
                Some(cli_tools::resolve_seed(
                    escrow_seed.as_deref(),
                    escrow_seed_file.as_deref(),
                    "escrow-seed",
                )?)
            } else {
                None
            };
            return cli_tools::operator_add(
                &enclave_url,
                &name,
                &config,
                xrpl_url.as_deref(),
                seed.as_deref(),
            )
            .await;
        }
        None => {
            // Default: run orchestrator with flattened RunArgs
        }
    }

    let cli = cli.run;

    // Before anything starts: a vault may not be enabled while a validator cannot verify
    // what its quotes claim. Checked here rather than left to the operational fact that
    // nobody has enabled one — an empty config is not a safety property, and a config
    // change must not be able to re-open a forge surface.
    if let Err(why) =
        vault_mm::refuse_unless_vault_quotes_are_verifiable(cli.vault_mm, cli.vault_dn)
    {
        anyhow::bail!(why);
    }
    // Resolve escrow address
    let escrow_address = match cli.escrow_address {
        Some(addr) => addr,
        None => {
            let config_data = std::fs::read_to_string(&cli.escrow_config).with_context(|| {
                format!(
                    "no --escrow-address and cannot read {}",
                    cli.escrow_config.display()
                )
            })?;
            let config: serde_json::Value =
                serde_json::from_str(&config_data).context("invalid escrow config JSON")?;
            config["xrpl_address"]
                .as_str()
                .context("missing xrpl_address in escrow config")?
                .to_string()
        }
    };

    // Initialize shard router — sets shard_id on each enclave at startup
    // The first enclave read of the server is below (the shard id); every one-shot startup read after it
    // turns its feature off on failure. Wait until the enclave answers so a joint enclave+orchestrator
    // start cannot leave those features off; refuse to start if it never answers.
    {
        let at = enclave_ready::await_enclave(
            &enclave_ready::HttpEnclave::new(&cli.enclave_url)?,
            90,
            Duration::from_secs(2),
        )
        .await?;
        info!(
            attempt = at,
            "the local enclave answers; continuing startup"
        );
    }
    // Which enclave-backed subsystems this node runs; each startup site below records its outcome, and a
    // watcher alarms on any configured one that is not running.
    let subsystems = Arc::new(subsystems::Subsystems::default());
    tokio::spawn(subsystems::watch(
        subsystems.clone(),
        Duration::from_secs(60),
    ));
    let shard_router = match &cli.shards_config {
        Some(path) => shard_router::ShardRouter::from_config(path).await?,
        None => shard_router::ShardRouter::single(&cli.enclave_url, 0).await?,
    };
    let shard_router = Arc::new(shard_router);

    // Initialize clients
    let perp = PerpClient::new(&cli.enclave_url)?;
    let perp_for_api = PerpClient::new(&cli.enclave_url)?;
    // #131 AC-R1: operator-capital senders (env OPERATOR_CAPITAL_SENDERS, comma-separated
    // XRPL r-addresses). Their payments to the escrow fund its on-chain operational fees
    // (SignerListSet multisig) and count as CUSTODY, not user deposits/liabilities.
    let operator_capital: Vec<String> = std::env::var("OPERATOR_CAPITAL_SENDERS")
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if !operator_capital.is_empty() {
        info!(
            count = operator_capital.len(),
            "operator-capital senders configured (payments = custody, not credited)"
        );
    }
    // #131 AC-BASE reserves-input attestation: decode the operator-capital r-addresses to
    // 20-byte XRPL AccountIDs (hex) ONCE, for the reserves-commit v2 snapshot commitment.
    // SAME config that governs the scanner exclusion, so the committed set matches what is
    // actually excluded. A malformed r-address is surfaced here and dropped from the set.
    let operator_capital_account_ids: Vec<String> = operator_capital
        .iter()
        .filter_map(|r| match crate::xrpl_signer::decode_xrpl_address(r) {
            Ok(id) => Some(hex::encode(id)),
            Err(e) => {
                warn!(addr = %r, error = %format!("{e:#}"),
                    "operator-capital r-address failed to decode — dropped from the attested set");
                None
            }
        })
        .collect();
    let monitor =
        XrplMonitor::new(&cli.xrpl_url, &escrow_address).with_operator_capital(operator_capital);
    let http_client = reqwest::Client::new();

    // Try to load persisted state
    match perp.load_state().await {
        Ok(_) => info!("loaded persisted state"),
        Err(_) => info!("no persisted state, starting fresh"),
    }

    // Create trading engine — always wire batch publisher (gated by is_sequencer flag).
    // bug-#2 fix: the sequencer identity stamped on every OrderBatch MUST be the libp2p PeerID
    // the election and the validator leader-gate use -- ONE identity, from the persisted p2p key,
    // never a separately-constructed string. Load the key HERE (before the engine) so the PeerID
    // is a construction invariant of the engine -- it can never exist with a wrong/unset
    // sequencer_id. The keypair is moved into P2PNode::new below, which derives the same PeerID.
    let p2p_keypair = p2p::load_or_create_identity(&cli.p2p_key_path)
        .context("failed to load or create libp2p identity")?;
    let our_peer_id = p2p_keypair.public().to_peer_id().to_string();
    let (trade_batch_tx, mut trade_batch_rx) = tokio::sync::mpsc::channel::<p2p::OrderBatch>(100);
    let mut engine = TradingEngine::new(&cli.market, perp_for_api, &our_peer_id);
    engine = engine.with_batch_publisher(trade_batch_tx.clone());

    let is_sequencer = Arc::new(AtomicBool::new(cli.priority == 0));
    // Validator replication health, shared with the HTTP status handler so the divergence
    // signal is readable by an operator with curl rather than only by a log scraper this
    // repo does not ship. See api::ReplicationHealth.
    let replication_health = Arc::new(crate::api::ReplicationHealth::default());
    let clock_health = Arc::new(crate::attested_clock::ClockHealth::default());
    let unl_health = Arc::new(crate::unl_refresh::UnlRefreshHealth::default());
    let mark_price = Arc::new(std::sync::atomic::AtomicI64::new(0));
    let funding_rate = Arc::new(std::sync::atomic::AtomicI64::new(0));
    let last_funding_time = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let (ws_tx, _) = tokio::sync::broadcast::channel::<WsEvent>(256);

    // Connect to PostgreSQL (optional — history disabled if not configured)
    let db = match &cli.database_url {
        Some(url) => db::Db::connect(url).await,
        None => {
            info!("no --database-url, trade history disabled");
            None
        }
    };

    // C5.1: Rebuild orderbook from persisted resting orders (failover recovery).
    if let Some(ref db) = db {
        let resting = db.load_resting_orders().await;
        if !resting.is_empty() {
            info!(count = resting.len(), "loading resting orders from PG");
            engine.load_orders(resting).await;
        }
    }

    // Load multisig signers config (optional — without it, withdrawals are disabled)
    let signers_config = match &cli.signers_config {
        Some(path) => {
            let data = std::fs::read_to_string(path)
                .with_context(|| format!("failed to read signers config: {}", path.display()))?;
            let mut cfg: withdrawal::SignersConfig =
                serde_json::from_str(&data).context("invalid signers config JSON")?;
            if cfg.escrow_address.is_empty() {
                cfg.escrow_address = escrow_address.clone();
            }
            info!(
                signers = cfg.signers.len(),
                quorum = cfg.quorum,
                "loaded multisig signers config"
            );
            Some(cfg)
        }
        None => {
            info!("no --signers-config, multisig withdrawals disabled");
            None
        }
    };

    // Create P2P signing relay channel
    let (signing_tx, signing_rx) = tokio::sync::mpsc::channel::<p2p::SigningRelay>(32);

    // REQ-8 PRG-2 part 4/4: Path A migration delegation-collection
    // channel. Constructed lazily — only allocated when signers_config
    // is present (delegation collection requires a local pool-account
    // signer). The Option<sender> is owned at this scope so the
    // admin listener spawn can consume it later.
    let path_a_delegation_tx: Option<tokio::sync::mpsc::Sender<p2p::PathADelegationRelay>>;
    let path_a_delegation_rx_holder: Option<
        tokio::sync::mpsc::Receiver<p2p::PathADelegationRelay>,
    >;
    if signers_config.is_some() {
        let (tx, rx) = tokio::sync::mpsc::channel::<p2p::PathADelegationRelay>(8);
        path_a_delegation_tx = Some(tx);
        path_a_delegation_rx_holder = Some(rx);
    } else {
        path_a_delegation_tx = None;
        path_a_delegation_rx_holder = None;
    }

    // β3.2b: membership-epoch collection channel — same shape as the Path-A
    // delegation channel. The membership-change admin trigger (β3.2b, next
    // increment) owns the sender, which drives LibP2PMembershipCollector; the
    // receiver lives in the p2p run-loop. The sender is HELD ALIVE here (a
    // dropped sender would make the run-loop's membership arm busy-spin on
    // recv()→None; an alive-but-idle sender makes it pend, never firing, until
    // the trigger sends). `_`-prefixed until the trigger threads it.
    let (membership_epoch_rx_holder, _membership_epoch_tx) = if signers_config.is_some() {
        let (tx, rx) = tokio::sync::mpsc::channel::<p2p::MembershipEpochRelay>(8);
        (Some(rx), Some(tx))
    } else {
        (None, None)
    };

    // β3.2b: membership-apply broadcast channel — the seal + projection
    // confirmation apply-broadcast (each node applies to its OWN loopback
    // enclave; the enclave admin API is never network-exposed, X-C1). Held alive
    // alongside the epoch channel; the admin trigger owns the sender.
    let (membership_apply_rx_holder, _membership_apply_tx) = if signers_config.is_some() {
        let (tx, rx) = tokio::sync::mpsc::channel::<p2p::MembershipApplyRelay>(8);
        (Some(rx), Some(tx))
    } else {
        (None, None)
    };

    // β4 Thread B: governance/repro bundle collection channel (the operator
    // trigger owns the sender). Same held-alive posture as the epoch channel.
    let (mrenclave_governance_rx_holder, _mrenclave_governance_tx) = if signers_config.is_some() {
        let (tx, rx) = tokio::sync::mpsc::channel::<p2p::MrenclaveGovernanceRelay>(8);
        (Some(rx), Some(tx))
    } else {
        (None, None)
    };
    // #131 AC-BASE-2″ P2-c: the SPV backing-gate ceremony channel (mirrors AC-BASE).
    let (spv_baseline_rx_holder, _spv_baseline_tx) = if signers_config.is_some() {
        let (tx, rx) = tokio::sync::mpsc::channel::<p2p::SpvBaselineRelay>(8);
        (Some(rx), Some(tx))
    } else {
        (None, None)
    };
    // #131 AC-BASE-2″ P2-c: the SPV baseline APPLY-broadcast channel — the ceremony
    // broadcasts the assembled proof + bundle so EVERY node seals its own custody floor
    // (mirrors membership_apply; the leader-only apply left validators unsealed → -84).
    let (spv_baseline_apply_rx_holder, _spv_baseline_apply_tx) = if signers_config.is_some() {
        let (tx, rx) = tokio::sync::mpsc::channel::<p2p::SpvBaselineApplyRelay>(8);
        (Some(rx), Some(tx))
    } else {
        (None, None)
    };
    // #131 §6: the UNL policy ceremony channel.
    let (unl_policy_rx_holder, _unl_policy_tx) = if signers_config.is_some() {
        let (tx, rx) = tokio::sync::mpsc::channel::<p2p::UnlPolicyRelay>(8);
        (Some(rx), Some(tx))
    } else {
        (None, None)
    };

    // #131 sweep Finding 2: the READ-ONLY cluster UNL status query channel.
    let (unl_status_rx_holder, _unl_status_tx) = if signers_config.is_some() {
        let (tx, rx) = tokio::sync::mpsc::channel::<p2p::UnlStatusRelay>(8);
        (Some(rx), Some(tx))
    } else {
        (None, None)
    };

    let peer_count = Arc::new(std::sync::atomic::AtomicU32::new(0));

    let log_health = Arc::new(log_node::LogHealth::new("starting"));
    // 10d-1d F3: the log's `final` / `orphaned` events go out on the WS `log` channel
    log_health.publish_events_to(ws_tx.clone());
    let log_api_cell: log_api::LogApiCell = Arc::new(std::sync::OnceLock::new());
    let maintenance_mode = Arc::new(std::sync::atomic::AtomicBool::new(matches!(
        std::env::var("PERP_MAINTENANCE").ok().as_deref(),
        Some("1") | Some("true") | Some("yes")
    )));

    // Q-BND-3: the last PUBLISHED reserves figures, so /v1/attestation/commitment can
    // state the custody-minus-liabilities gap instead of only describing it. Declared
    // here because AppState needs it and the publisher fills it later.
    let reserves_figures_cache: reserves_publisher::ReservesFiguresCache =
        std::sync::Arc::new(std::sync::Mutex::new(None));

    // GAP B withdrawal reconcile journal (producer side). Gated on PERP_WITHDRAWAL_RECONCILE,
    // the same switch as the reconcile loop, so reserved withdrawals are durably recorded for
    // the loop + boot sweep to settle (finalize) or unwind (R-b). A corrupt/unreadable journal
    // FAILS startup rather than silently stranding in-flight rows (margin debited, slot held).
    let withdrawal_journal =
        if std::env::var("PERP_WITHDRAWAL_RECONCILE").ok().as_deref() == Some("1") {
            let path = std::env::var("PERP_WITHDRAWAL_JOURNAL")
                .unwrap_or_else(|_| "withdrawal_reconcile_journal.json".to_string());
            let handle = withdrawal_reconcile::JournalHandle::open(&path)
                .context("opening the withdrawal reconcile journal")?;
            info!(path = %path, "withdrawal-reconcile journal opened");
            Some(handle)
        } else {
            None
        };

    // The bounded mark: polled from the enclave's price status for the market data, with a warning
    // when the mark stays held back by its per-second bound.
    let mark_clamp = Arc::new(mark_clamp::MarkClampState::default());
    tokio::spawn(mark_clamp::run_monitor(
        PerpClient::new(&cli.enclave_url)?,
        mark_clamp.clone(),
        Duration::from_secs(cli.mark_clamp_poll_secs),
        cli.mark_clamp_alert_polls,
    ));

    let app_state = Arc::new(AppState {
        subsystems: subsystems.clone(),
        engine,
        perp: PerpClient::new(&cli.enclave_url)?,
        ws_tx: ws_tx.clone(),
        is_sequencer: is_sequencer.clone(),
        mark_price: mark_price.clone(),
        funding_rate: funding_rate.clone(),
        last_funding_time: last_funding_time.clone(),
        xrpl_url: cli.xrpl_url.clone(),
        escrow_address: escrow_address.clone(),
        signers_config: signers_config.clone(),
        signing_tx: if signers_config.is_some() {
            Some(signing_tx)
        } else {
            None
        },
        withdrawal_journal: withdrawal_journal.clone(),
        db: db.clone(),
        shard_router: shard_router.clone(),
        peer_count: peer_count.clone(),
        start_time: Instant::now(),
        replication: replication_health.clone(),
        attested_clock: clock_health.clone(),
        unl_refresh: unl_health.clone(),
        reserves_figures: Some(reserves_figures_cache.clone()),
        maintenance_mode: maintenance_mode.clone(),
        log_health: log_health.clone(),
        log_api: log_api_cell.clone(),
        mark_clamp: mark_clamp.clone(),
    });

    // Start API server
    let api_listen = cli.api_listen.clone();
    let api_state = app_state.clone();
    let _api_handle = tokio::spawn(async move {
        let router = api::router(api_state);
        let listener = tokio::net::TcpListener::bind(&api_listen).await.unwrap();
        info!(listen = %api_listen, "API server started");
        axum::serve(listener, router).await.unwrap();
    });

    // Start P2P node (gossipsub for order flow replication + election)
    let (batch_tx, mut batch_rx) =
        tokio::sync::mpsc::channel::<(p2p::OrderBatch, Option<String>)>(100);
    let (election_inbound_tx, election_inbound_rx) =
        tokio::sync::mpsc::channel::<election::ElectionMessage>(100);
    // Gossip topics + identify are namespaced by THIS cluster's escrow, so a co-located cluster
    // (rehearsal, mainnet-sandbox) can never exchange messages with this one, even if mis-peered.
    let mut p2p_node = p2p::P2PNode::new(
        &cli.p2p_listen,
        &escrow_address,
        p2p_keypair,
        batch_tx,
        election_inbound_tx,
        peer_count.clone(),
    )
    .await
    .context("failed to start P2P node")?;

    // bug-#2 regression guard: the identity we STAMP on batches (engine sequencer_id ==
    // our_peer_id) MUST equal the libp2p PeerID the election + leader-gate compare against. Both
    // derive from the same persisted p2p key, so this holds by construction; assert it at boot so
    // a future reorder that re-splits the two identities fails LOUDLY here instead of going
    // silently inert (validators dropping every batch) -- exactly how this bug hid all along.
    if our_peer_id != p2p_node.peer_id.to_string() {
        anyhow::bail!(
            "sequencer identity split: batches stamped {our_peer_id} but the leader-gate uses \
             {} -- validators would drop every batch (bug #2)",
            p2p_node.peer_id
        );
    }

    // Wire P2P publishing channels
    let (pub_tx, pub_rx) = tokio::sync::mpsc::channel::<p2p::OrderBatch>(100);
    p2p_node.set_publish_channel(pub_rx);

    let (election_outbound_tx, election_outbound_rx) =
        tokio::sync::mpsc::channel::<election::ElectionMessage>(100);
    p2p_node.set_election_publish_channel(election_outbound_rx);

    // Wire P2P state events replication
    let (events_pub_tx, events_pub_rx) = tokio::sync::mpsc::channel::<p2p::StateEvent>(256);
    let (events_inbound_tx, mut events_inbound_rx) =
        tokio::sync::mpsc::channel::<p2p::StateEvent>(256);
    p2p_node.set_events_publish_channel(events_pub_rx);
    p2p_node.set_events_inbound_channel(events_inbound_tx);

    // Wire Path A (peer DCAP attestation + v2 FROST share transport).
    // Publish senders are held for future drivers (periodic announce,
    // re-DKG share export); inbound receivers drive the verify / import
    // tasks below.
    let (peer_quote_pub_tx, peer_quote_pub_rx) =
        tokio::sync::mpsc::channel::<p2p::PeerQuoteMessage>(32);
    let (peer_quote_in_tx, mut peer_quote_in_rx) =
        tokio::sync::mpsc::channel::<p2p::PeerQuoteMessage>(32);
    p2p_node.set_peer_quote_publish_channel(peer_quote_pub_rx);
    p2p_node.set_peer_quote_inbound_channel(peer_quote_in_tx);

    let (share_v2_pub_tx, share_v2_pub_rx) =
        tokio::sync::mpsc::channel::<p2p::ShareEnvelopeV2Message>(32);
    let (share_v2_in_tx, mut share_v2_in_rx) =
        tokio::sync::mpsc::channel::<p2p::ShareEnvelopeV2Message>(32);
    p2p_node.set_share_v2_publish_channel(share_v2_pub_rx);
    p2p_node.set_share_v2_inbound_channel(share_v2_in_tx);

    // Phase 2.1c-D — DKG-step channels. Both leader and followers
    // publish (leader: *Start, followers: *Done) and listen.
    let (dkg_step_pub_tx, dkg_step_pub_rx) = tokio::sync::mpsc::channel::<p2p::DkgStepMessage>(32);
    let (dkg_step_in_tx, dkg_step_in_rx) = tokio::sync::mpsc::channel::<p2p::DkgStepMessage>(32);
    p2p_node.set_dkg_step_publish_channel(dkg_step_pub_rx);
    p2p_node.set_dkg_step_inbound_channel(dkg_step_in_tx);

    // Best-effort: fetch local ECDH identity pubkey to drive the share-v2
    // recipient filter. Non-fatal — older enclaves or SGX-less dev boxes
    // will simply have Path A unreachable.
    let ecdh_bootstrap = pool_path_a_client::PoolPathAClient::new(&cli.enclave_url)?;
    match ecdh_bootstrap.ecdh_pubkey().await {
        Ok(pk) => {
            info!(ecdh_pubkey = %pk, "fetched local ECDH identity for Path A");
            p2p_node.set_local_ecdh_pubkey(pk);
            subsystems.running("path-a-recipient-filter");
        }
        Err(e) => {
            subsystems.disabled("path-a-recipient-filter", format!("{e:#}"));
            warn!(
                "Path A: failed to fetch local ECDH pubkey ({:#}) — \
                 recipient filter disabled, share-v2 import will still \
                 be enforced by the enclave attest cache",
                e
            );
        }
    }

    // Spawn the Path A peer-attestation task (challenge-response, see
    // p2p::PeerQuoteMessage). It handles all three message kinds:
    //   Announce  → ask OUR enclave for a single-use nonce for that peer, publish Challenge
    //               (legacy fallback when our enclave predates challenges: verify the
    //               announced quote as before);
    //   Challenge → if addressed to one of OUR group identities, quote over the nonce,
    //               publish Response;
    //   Response  → if it answers a challenge WE issued, verify it with that nonce,
    //               which populates the enclave's attest cache.
    // REQ-β3.2c-impl (X-β3.2c-7): shared record of each DCAP-verified peer's
    // advertised current epoch. Written by this task (ONLY on a verified quote),
    // read by the newcomer join-brain as its independent "current epoch"
    // reference to reject a stale bundle.
    let observed_epochs = Arc::new(bootstrap_join::ObservedPeerEpochs::new());
    let observed_for_verifier = observed_epochs.clone();
    let verifier_client = pool_path_a_client::PoolPathAClient::new(&cli.enclave_url)?;
    let mesh_pub_tx = peer_quote_pub_tx.clone();
    // This node's attestable identities, one per configured Path A group: the
    // enclave that answers challenges for it, and its epoch source (as the announcer).
    let mut mesh_provers = Vec::new();
    for group in shard_router.path_a_groups() {
        let admin_base = group
            .enclave_url
            .trim_end_matches('/')
            .trim_end_matches("/v1")
            .trim_end_matches('/')
            .to_string();
        mesh_provers.push((
            group.shard_id,
            mesh_attest::norm(&group.group_id_hex),
            pool_path_a_client::PoolPathAClient::new(&group.enclave_url)?,
            membership_http::HttpEpochDigestSource::new(
                http_helpers::loopback_http_client(Duration::from_secs(30))?,
                admin_base,
            ),
        ));
    }
    // Signer-set member attestation (member_attest): this node verifies other nodes' signing
    // accounts into its enclave, and proves its own when challenged. The holder side needs this
    // node's signing account (signers config) and its local enclave.
    // A node's enclave keys member records by its own shard: the shard configured for the
    // enclave URL the attestor talks to, or 0 on a node whose shards config does not name it
    // (a single-shard node).
    let member_shard = |url: &str| -> u32 {
        shard_router.shard_of_url(url).unwrap_or_else(|| {
            if shard_router.count() > 1 {
                warn!(url = %url, "member attest: no configured shard has this enclave URL; using shard 0");
            }
            0
        })
    };
    let member_escrow = xrpl_signer::decode_xrpl_address(&escrow_address).ok();
    let member_local = match signers_config.as_ref() {
        Some(cfg) => {
            let (url, signer) = match (&cfg.local_signer, cfg.signers.first()) {
                (Some(l), _) => (l.enclave_url.clone(), Some(l)),
                (None, Some(f)) => (cli.enclave_url.clone(), Some(f)),
                (None, None) => (cli.enclave_url.clone(), None),
            };
            match signer.map(|s| {
                (
                    xrpl_signer::decode_xrpl_address(&s.xrpl_address),
                    s.address.clone(),
                )
            }) {
                Some((Ok(aid), pool_address))
                    if http_helpers::ensure_loopback_url(&url).is_ok() =>
                {
                    Some((url, member_attest::LocalMember::new(&aid, &pool_address)))
                }
                Some(_) => {
                    warn!("member attest: local signer unusable (r-address or non-loopback enclave); this node will not announce its account");
                    None
                }
                None => None,
            }
        }
        None => None,
    };
    let mut member_attestor = match member_escrow {
        Some(escrow) => {
            let (url, local) = match member_local.clone() {
                Some((url, local)) => (url, Some(local)),
                None => (cli.enclave_url.clone(), None),
            };
            Some(member_attest::MemberAttestor::new(
                pool_path_a_client::PoolPathAClient::new(&url)?,
                &escrow,
                member_shard(&url),
                local,
            ))
        }
        None => {
            warn!("member attest: escrow address does not decode; member attestation disabled");
            None
        }
    };
    let _peer_quote_verifier = tokio::spawn(async move {
        use membership_coordinator::EpochDigestSource;
        use p2p::PeerQuoteMessage as M;
        let mut outstanding = mesh_attest::Outstanding::default();
        let mut challenge_gate = mesh_attest::RateGate::default();
        let mut quote_gate = mesh_attest::RateGate::default();
        while let Some(msg) = peer_quote_in_rx.recv().await {
            let now_ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let now = Instant::now();
            if matches!(
                msg,
                M::MemberAnnounce { .. } | M::MemberChallenge { .. } | M::MemberResponse { .. }
            ) {
                if let Some(att) = member_attestor.as_mut() {
                    if let Some(out) = att.on_message(msg, now_ts, now).await {
                        if mesh_pub_tx.send(out).await.is_err() {
                            warn!("member attest: publish channel closed");
                            break;
                        }
                    }
                }
                continue;
            }
            match msg {
                M::Announce {
                    peer_pubkey,
                    shard_id,
                    group_id,
                    quote,
                    timestamp: _,
                    authority_epoch,
                } => {
                    let key = mesh_attest::PeerKey::new(&peer_pubkey, shard_id, &group_id);
                    let gate_key = format!("{}/{}/{}", key.peer_pubkey, shard_id, key.group_id);
                    if !challenge_gate.allow(&gate_key, now) {
                        continue;
                    }
                    match verifier_client
                        .attest_mesh_challenge(&key.peer_pubkey, shard_id, &key.group_id, now_ts)
                        .await
                    {
                        Ok(Some(nonce)) => {
                            let my_pk = match verifier_client.ecdh_pubkey().await {
                                Ok(pk) => mesh_attest::norm(&pk),
                                Err(e) => {
                                    warn!("mesh attest: local ecdh_pubkey failed: {:#}", e);
                                    continue;
                                }
                            };
                            outstanding.record(key.clone(), &nonce, now);
                            let ch = M::Challenge {
                                verifier_pubkey: my_pk,
                                peer_pubkey: key.peer_pubkey.clone(),
                                shard_id,
                                group_id: key.group_id.clone(),
                                nonce,
                            };
                            if mesh_pub_tx.send(ch).await.is_err() {
                                warn!("mesh attest: publish channel closed");
                                break;
                            }
                            debug!(peer_pubkey = %key.peer_pubkey, "issued attestation challenge");
                        }
                        Ok(None) => {
                            // Our enclave predates challenge-response: the legacy flow.
                            if quote.is_empty() {
                                debug!(peer_pubkey = %peer_pubkey, "announce without a legacy quote; nothing to verify");
                                continue;
                            }
                            match verifier_client
                                .attest_verify_peer_quote(
                                    &quote,
                                    &peer_pubkey,
                                    shard_id,
                                    &group_id,
                                    now_ts,
                                    None,
                                )
                                .await
                            {
                                Ok(Some(mre)) => {
                                    observed_for_verifier.record(&peer_pubkey, authority_epoch);
                                    info!(peer_pubkey = %peer_pubkey, mrenclave = %mre, epoch = authority_epoch, "verified peer quote (legacy)")
                                }
                                Ok(None) => {
                                    warn!(peer_pubkey = %peer_pubkey, "peer quote verification refused (403)")
                                }
                                Err(e) => {
                                    warn!(peer_pubkey = %peer_pubkey, "peer quote verify error: {:#}", e)
                                }
                            }
                        }
                        Err(e) => {
                            warn!(peer_pubkey = %peer_pubkey, "mesh attest: challenge issue failed: {:#}", e)
                        }
                    }
                }
                M::Challenge {
                    verifier_pubkey,
                    peer_pubkey,
                    shard_id,
                    group_id,
                    nonce,
                } => {
                    let group_id = mesh_attest::norm(&group_id);
                    let Some((_, _, client, epoch_src)) = mesh_provers
                        .iter()
                        .find(|(s, g, _, _)| *s == shard_id && *g == group_id)
                    else {
                        continue;
                    };
                    let my_pk = match client.ecdh_pubkey().await {
                        Ok(pk) => mesh_attest::norm(&pk),
                        Err(e) => {
                            warn!(shard_id, "mesh attest: local ecdh_pubkey failed: {:#}", e);
                            continue;
                        }
                    };
                    if mesh_attest::norm(&peer_pubkey) != my_pk {
                        continue; // addressed to another node
                    }
                    let nonce = mesh_attest::norm(&nonce);
                    if nonce.len() != 64 || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
                        warn!("mesh attest: malformed challenge nonce dropped");
                        continue;
                    }
                    let verifier_pubkey = mesh_attest::norm(&verifier_pubkey);
                    if !quote_gate.allow(&verifier_pubkey, now) {
                        debug!(verifier = %verifier_pubkey, "mesh attest: challenge rate-limited");
                        continue;
                    }
                    let quote = match client
                        .attestation_quote_mesh_nonce(shard_id, &group_id, &nonce)
                        .await
                    {
                        Ok(q) => q,
                        Err(e) => {
                            warn!(shard_id, "mesh attest: challenged quote failed: {:#}", e);
                            continue;
                        }
                    };
                    let authority_epoch =
                        epoch_src.current_epoch().await.map(|(e, _)| e).unwrap_or(0);
                    let resp = M::Response {
                        peer_pubkey: my_pk,
                        verifier_pubkey,
                        shard_id,
                        group_id,
                        nonce,
                        quote,
                        authority_epoch,
                    };
                    if mesh_pub_tx.send(resp).await.is_err() {
                        warn!("mesh attest: publish channel closed");
                        break;
                    }
                }
                M::Response {
                    peer_pubkey,
                    verifier_pubkey,
                    shard_id,
                    group_id,
                    nonce,
                    quote,
                    authority_epoch,
                } => {
                    let key = mesh_attest::PeerKey::new(&peer_pubkey, shard_id, &group_id);
                    if !outstanding.answers(&key, &nonce, now) {
                        continue; // not an answer to a challenge of ours
                    }
                    let addressed_to_us = match verifier_client.ecdh_pubkey().await {
                        Ok(pk) => mesh_attest::norm(&pk) == mesh_attest::norm(&verifier_pubkey),
                        Err(e) => {
                            warn!("mesh attest: local ecdh_pubkey failed: {:#}", e);
                            false
                        }
                    };
                    if !addressed_to_us {
                        continue;
                    }
                    let nonce = mesh_attest::norm(&nonce);
                    match verifier_client
                        .attest_verify_peer_quote(
                            &quote,
                            &key.peer_pubkey,
                            shard_id,
                            &key.group_id,
                            now_ts,
                            Some(&nonce),
                        )
                        .await
                    {
                        Ok(Some(mre)) => {
                            outstanding.complete(&key, &nonce);
                            // X-β3.2c-7: record the epoch ONLY for a peer whose quote
                            // verified (admit()-passed → in peer_attest_cache), so a
                            // debug / wrong-MRENCLAVE peer cannot inject an epoch.
                            observed_for_verifier.record(&key.peer_pubkey, authority_epoch);
                            info!(peer_pubkey = %key.peer_pubkey, mrenclave = %mre, epoch = authority_epoch, "verified peer quote (challenged)")
                        }
                        Ok(None) => {
                            warn!(peer_pubkey = %key.peer_pubkey, "peer quote verification refused (403)")
                        }
                        Err(e) => {
                            warn!(peer_pubkey = %key.peer_pubkey, "peer quote verify error: {:#}", e)
                        }
                    }
                }
                M::MemberAnnounce { .. } | M::MemberChallenge { .. } | M::MemberResponse { .. } => {
                    // handled above
                }
            }
        }
    });

    // Phase 2.1c-D — DKG coordinator state (shared between the share-v2
    // importer and the follower handler) so the importer can look up
    // sender VSS commitments when DKG-bootstrap envelopes arrive.
    let dkg_active: Arc<tokio::sync::Mutex<Option<dkg_coordinate::ActiveCeremony>>> =
        Arc::new(tokio::sync::Mutex::new(None));

    // Spawn Path A share-v2 importer — envelopes addressed to us (the
    // recipient filter already dropped the rest in p2p.rs) are passed
    // to either /v1/pool/dkg/round2-import-share-v2 (DKG bootstrap,
    // discriminated by group_id == zeros sentinel) or
    // /v1/pool/frost/share-import-v2 (post-DKG share rotation).
    let importer_client = pool_path_a_client::PoolPathAClient::new(&cli.enclave_url)?;
    let dkg_active_for_importer = dkg_active.clone();
    let _share_v2_importer = tokio::spawn(async move {
        while let Some(msg) = share_v2_in_rx.recv().await {
            if let Err(e) = dkg_coordinate::route_inbound_share_v2(
                &importer_client,
                &dkg_active_for_importer,
                msg,
            )
            .await
            {
                warn!("share-v2 routing error: {e}");
            }
        }
    });

    // Path A peer-quote announcer — one per shard with a configured FROST
    // group_id in shards.toml. Loops every PEER_QUOTE_INTERVAL_SECS, fetches
    // ECDH pubkey + report_data + DCAP quote, sends Announce. Attest-cache
    // TTL is 5 min, so the interval is set a minute under that.
    const PEER_QUOTE_INTERVAL_SECS: u64 = 240;
    for group in shard_router.path_a_groups() {
        let announcer_client = pool_path_a_client::PoolPathAClient::new(&group.enclave_url)?;
        let pub_tx = peer_quote_pub_tx.clone();
        let shard_id = group.shard_id;
        let group_id = group.group_id_hex.clone();
        // X-β3.2c-7: announce THIS node's current sealed epoch so joining
        // newcomers get an independent epoch reference. Sourced from the LOCAL
        // admin epoch-digest (loopback, X-C1); a fresh / not-yet-bootstrapped node
        // reports 0, which the newcomer's max-over-verified-peers rule harmlessly
        // ignores. group.enclave_url ends in "/v1"; the digest source re-adds it.
        let epoch_admin_base = group
            .enclave_url
            .trim_end_matches('/')
            .trim_end_matches("/v1")
            .trim_end_matches('/')
            .to_string();
        let epoch_client = http_helpers::loopback_http_client(Duration::from_secs(30))?;
        let epoch_src = membership_http::HttpEpochDigestSource::new(epoch_client, epoch_admin_base);
        let announcer = tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(PEER_QUOTE_INTERVAL_SECS));
            loop {
                tick.tick().await;
                let now_ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let my_pk = match announcer_client.ecdh_pubkey().await {
                    Ok(v) => v,
                    Err(e) => {
                        warn!(shard_id, "announcer ecdh_pubkey failed: {:#}", e);
                        continue;
                    }
                };
                // The legacy nonce-less quote, made only by an enclave that predates
                // challenge-response; a current enclave answers "retired" and the
                // announce carries just the pubkey (peers then challenge us).
                let quote = match announcer_client
                    .attestation_quote_ecdh_identity(shard_id, &group_id)
                    .await
                {
                    Ok(v) => v.unwrap_or_default(),
                    Err(e) => {
                        warn!(shard_id, "announcer attestation_quote failed: {:#}", e);
                        continue;
                    }
                };
                // X-β3.2c-7: our current sealed epoch (0 if not bootstrapped).
                let authority_epoch = {
                    use membership_coordinator::EpochDigestSource;
                    epoch_src
                        .current_epoch()
                        .await
                        .map(|(e, _digest)| e)
                        .unwrap_or(0)
                };
                let msg = p2p::PeerQuoteMessage::Announce {
                    peer_pubkey: my_pk,
                    shard_id,
                    group_id: group_id.clone(),
                    quote,
                    timestamp: now_ts,
                    authority_epoch,
                };
                if pub_tx.send(msg).await.is_err() {
                    warn!(shard_id, "announcer channel closed — exiting");
                    break;
                }
                info!(shard_id, group_id = %group_id, "queued peer-quote announce");
            }
        });
        subsystems.running_task(&format!("announcer/shard-{shard_id}"), announcer);
    }

    // Signer-set member announcer: advertise this node's signing account every
    // ANNOUNCE_INTERVAL and soon after a new mesh connection, so the other nodes'
    // enclaves hold a live attestation of it (they challenge, we answer above).
    if let (Some(escrow), Some((url, local))) = (member_escrow, member_local) {
        let announcer = member_attest::MemberAttestor::new(
            pool_path_a_client::PoolPathAClient::new(&url)?,
            &escrow,
            member_shard(&url),
            Some(local),
        );
        let pub_tx = peer_quote_pub_tx.clone();
        let peers = peer_count.clone();
        let task = tokio::spawn(async move {
            let mut last_at: Option<Instant> = None;
            let mut last_peers = 0u32;
            let mut tick = tokio::time::interval(member_attest::ANNOUNCE_POLL);
            loop {
                tick.tick().await;
                let n = peers.load(std::sync::atomic::Ordering::Relaxed);
                let now = Instant::now();
                let due = match last_at {
                    None => n > 0,
                    Some(at) => {
                        let since = now.saturating_duration_since(at);
                        since >= member_attest::ANNOUNCE_INTERVAL
                            || (n > last_peers && since >= member_attest::ANNOUNCE_MIN_SPACING)
                    }
                };
                if !due {
                    if n < last_peers {
                        last_peers = n;
                    }
                    continue;
                }
                let Some(msg) = announcer.announce(member_attest::now_ts()).await else {
                    continue;
                };
                if pub_tx.send(msg).await.is_err() {
                    warn!("member announcer channel closed — exiting");
                    break;
                }
                last_at = Some(now);
                last_peers = n;
                debug!(peers = n, "queued signer-set member announce");
            }
        });
        subsystems.running_task("member-announcer", task);
    }

    // THE OPERATOR ROSTER AUTHORITY, built ONCE and shared by every admin listener below
    // (authority model B). It is the single source of the allowlist: who may request which admin
    // op. Replaces the old per-listener `signers_config.signers[]` lists, which named the enclave
    // node identities — keys nobody holds off-enclave, so nothing could ever authenticate to
    // them. If --operator-roster/--operator-pub are unset, or the roster fails to verify/load,
    // this is FAIL-CLOSED: every admin surface serves nothing. On testnet-under-construction that
    // is acceptable; what is not acceptable is a surface that is open or that admits a credential
    // no operator holds.
    let roster_authority = {
        use crate::operator_roster::RosterAuthority;
        match cli.operator_roster.clone() {
            Some(roster_path) => {
                // Fail fast if the verification tool itself is missing/old, so the reason reads
                // as "the box lacks ssh-keygen -Y" rather than "the roster is bad".
                if let Err(e) = operator_roster::probe_ssh_keygen() {
                    warn!("roster verification unavailable ({e}) — admin surfaces FAIL CLOSED");
                }
                let sig_path = roster_path.with_extension(format!(
                    "{}.sig",
                    roster_path
                        .extension()
                        .and_then(|s| s.to_str())
                        .unwrap_or("toml")
                ));
                // Anti-rollback across restarts: the persisted high-water is the version floor.
                // This is the ONLY roster load (there is no SIGHUP/admin reload); any future
                // reload must go through `load_with_high_water` with this same file.
                let high_water = operator_roster::HighWater::new(cli.roster_high_water.clone());
                match operator_roster::load_with_high_water(&high_water, &escrow_address, || {
                    operator_roster::load_baked(
                        &roster_path,
                        &sig_path,
                        cli.operator_pub.as_deref(),
                        &escrow_address,
                        None,
                    )
                }) {
                    Ok(r) => {
                        let a = Arc::new(RosterAuthority::new(r));
                        info!(version = ?a.version(), high_water = %high_water.path().display(), "operator roster loaded and SSHSIG-verified; admin surfaces gated by it");
                        a
                    }
                    Err(e) => {
                        warn!("operator roster did NOT load ({e}) — admin surfaces FAIL CLOSED (serve nothing)");
                        Arc::new(RosterAuthority::fail_closed())
                    }
                }
            }
            None => {
                warn!("no --operator-roster — admin surfaces FAIL CLOSED (serve nothing). This is authority model B; configure a roster to serve them.");
                Arc::new(RosterAuthority::fail_closed())
            }
        }
    };

    // Path A re-DKG share-v2 export driver — spawned only when the
    // operator opts in via --admin-listen. Binds loopback-only; the
    // export function it fronts is also callable as a library from any
    // future in-process driver (e.g., automated re-DKG orchestration).
    if let Some(admin_listen) = cli.admin_listen.clone() {
        let admin_state = Arc::new(path_a_redkg::AdminState {
            client: pool_path_a_client::PoolPathAClient::new(&cli.enclave_url)?,
            share_v2_pub_tx: share_v2_pub_tx.clone(),
            groups: shard_router.path_a_groups().to_vec(),
            authority: roster_authority.clone(),
        });
        let _admin_handle = tokio::spawn(async move {
            if let Err(e) = path_a_redkg::spawn_admin_listener(admin_listen, admin_state).await {
                error!("Path A admin listener exited: {:#}", e);
            }
        });
    }

    // Phase 2.1c-D — DKG coordinator (follower handler always runs;
    // leader admin route only spawns when --dkg-admin-listen is set).
    // Built only if signers_config + local_signer + ECDH pubkey are
    // all available; otherwise the cluster is in a pre-bootstrap
    // state and the coordinator stays dormant.
    if let Some(cfg) = signers_config.as_ref() {
        if let Some(local) = cfg.local_signer.as_ref() {
            let local_ecdh = match pool_path_a_client::PoolPathAClient::new(&cli.enclave_url)?
                .ecdh_pubkey()
                .await
            {
                Ok(pk) => pk,
                Err(e) => {
                    subsystems.disabled("dkg-coordinator", format!("{e:#}"));
                    warn!("DKG coordinator: failed to fetch local ECDH pubkey ({e}); coordinator disabled");
                    String::new()
                }
            };
            if !local_ecdh.is_empty() {
                let mut peers = std::collections::HashMap::new();
                for s in &cfg.signers {
                    if s.xrpl_address == local.xrpl_address {
                        continue;
                    }
                    if let Some(ref ecdh) = s.ecdh_pubkey {
                        peers.insert(s.xrpl_address.clone(), ecdh.to_lowercase());
                    }
                }
                let identity = dkg_coordinate::LocalIdentity {
                    xrpl_address: local.xrpl_address.clone(),
                    ecdh_pubkey: local_ecdh,
                    peers,
                };
                let coord_state = Arc::new(dkg_coordinate::CoordinatorState {
                    client: pool_path_a_client::PoolPathAClient::new(&cli.enclave_url)?,
                    identity,
                    dkg_step_pub: dkg_step_pub_tx.clone(),
                    share_v2_pub: share_v2_pub_tx.clone(),
                    active: dkg_active.clone(),
                    authority: roster_authority.clone(),
                });

                // Always spawn the follower handler.
                let follower_state = coord_state.clone();
                subsystems.running_task(
                    "dkg-coordinator",
                    tokio::spawn(async move {
                        dkg_coordinate::run_follower(follower_state, dkg_step_in_rx).await;
                    }),
                );

                // Leader admin listener (operator opts in).
                if let Some(addr) = cli.dkg_admin_listen.clone() {
                    let leader_state = coord_state.clone();
                    tokio::spawn(async move {
                        if let Err(e) =
                            dkg_coordinate::spawn_admin_listener(addr, leader_state).await
                        {
                            error!("DKG admin listener exited: {e}");
                        }
                    });
                }
                info!("DKG coordinator initialized (follower active)");
            }
        } else {
            info!("DKG coordinator dormant: no local_signer in signers_config");
        }
    } else {
        info!("DKG coordinator dormant: no --signers-config");
    }

    // REQ-β3.2c-impl: the newcomer join-brain — one task per node. An existing
    // member serves joins (source role); a fresh node joins (newcomer role) until
    // it seals, then becomes source-capable. Gated on the same config as
    // membership (escrow + signers_config + local_signer) plus a configured
    // Path-A group for the shard/group identity. The orchestrator is UNTRUSTED —
    // every security property is enforced by the enclave on import.
    if let (Some(cfg), Some(group)) = (
        signers_config.as_ref(),
        shard_router.path_a_groups().first(),
    ) {
        if let Some(local) = cfg.local_signer.as_ref() {
            let join_ecdh = match pool_path_a_client::PoolPathAClient::new(&cli.enclave_url)?
                .ecdh_pubkey()
                .await
            {
                Ok(pk) => pk.to_lowercase(),
                Err(e) => {
                    subsystems.disabled("join-brain", format!("{e:#}"));
                    warn!("join-brain: fetch local ECDH pubkey failed ({e}); join-brain disabled");
                    String::new()
                }
            };
            match (
                crate::xrpl_signer::decode_xrpl_address(&escrow_address),
                crate::xrpl_signer::decode_xrpl_address(&local.xrpl_address),
            ) {
                (Ok(escrow), Ok(my_aid)) if !join_ecdh.is_empty() => {
                    let (bootstrap_pub_tx, bootstrap_pub_rx) =
                        tokio::sync::mpsc::channel::<p2p::BootstrapMessage>(32);
                    let (bootstrap_in_tx, bootstrap_in_rx) =
                        tokio::sync::mpsc::channel::<p2p::BootstrapMessage>(32);
                    p2p_node.set_bootstrap_publish_channel(bootstrap_pub_rx);
                    p2p_node.set_bootstrap_inbound_channel(bootstrap_in_tx);
                    // --enclave-url ends in /v1; the bootstrap-bundle + sync-state
                    // admin routes re-add it, so strip to the bare loopback base.
                    let enclave_admin_base = cli
                        .enclave_url
                        .trim_end_matches('/')
                        .trim_end_matches("/v1")
                        .trim_end_matches('/')
                        .to_string();
                    let join_tickets = match cli.join_admin_listen.clone() {
                        Some(addr) => {
                            let book = join_ticket::JoinTickets::new();
                            let app = join_ticket::router(book.clone());
                            tokio::spawn(async move {
                                if let Err(e) = admin_listen::serve_admin(
                                    "join-admin-listen",
                                    &addr,
                                    app,
                                    "join-ticket",
                                )
                                .await
                                {
                                    error!("join ticket admin listener exited: {e}");
                                }
                            });
                            Some(book)
                        }
                        None => None,
                    };
                    let brain = bootstrap_join::JoinBrain {
                        join_tickets,
                        db: db.clone(),
                        observed: observed_epochs.clone(),
                        client: http_helpers::loopback_http_client(Duration::from_secs(30))?,
                        enclave_admin_base,
                        escrow_hex: hex::encode(escrow),
                        shard_id: group.shard_id,
                        group_id_hex: group.group_id_hex.to_lowercase(),
                        my_ecdh_pk: join_ecdh,
                        my_account_id_hex: hex::encode(my_aid),
                        publish_tx: bootstrap_pub_tx,
                    };
                    subsystems.running_task(
                        "join-brain",
                        tokio::spawn(async move {
                            bootstrap_join::run_join_brain(brain, bootstrap_in_rx).await;
                        }),
                    );
                    info!(shard_id = group.shard_id, "β3.2c join-brain spawned");
                }
                _ => {
                    // An ECDH failure was recorded above with its cause; otherwise an address did not decode.
                    if !join_ecdh.is_empty() {
                        subsystems.disabled(
                            "join-brain",
                            "the escrow or local r-address does not decode",
                        );
                    }
                    warn!(
                        "join-brain disabled: escrow/local r-address decode failed or ECDH pubkey unavailable"
                    )
                }
            }
        }
    }

    // Phase 2.2-C — SignerListSet governance admin listener. Only
    // spawned when the operator opts in via --signerlist-admin-listen
    // AND signers_config + escrow_address are available. The listener
    // shares the same libp2p signing relay (signing_tx) used by
    // withdraw, so the same X-C1-hardened policy in p2p.rs gates both
    // tx types.
    if let Some(addr) = cli.signerlist_admin_listen.clone() {
        match signers_config.as_ref() {
            Some(cfg) => {
                let signing_request_tx = app_state.signing_tx.clone().context(
                    "signerlist-update needs the libp2p signing relay; \
                         signers_config was set but signing_tx is None",
                )?;
                let admin_state = Arc::new(signerlist_update::AdminState {
                    xrpl_url: cli.xrpl_url.clone(),
                    escrow_address: escrow_address.clone(),
                    signers_config: cfg.clone(),
                    signing_request_tx,
                    enclave_url: cli.enclave_url.clone(),
                    authority: roster_authority.clone(),
                });
                tokio::spawn(async move {
                    if let Err(e) = signerlist_update::spawn_admin_listener(addr, admin_state).await
                    {
                        error!("signerlist-update admin listener exited: {e}");
                    }
                });
                info!("signerlist-update admin listener configured");
            }
            None => {
                warn!(
                    "--signerlist-admin-listen ignored: requires --signers-config (with quorum + signers)"
                );
            }
        }
    }

    // β3.2b — the off-chain membership-change admin listener. Spawned when
    // --membership-admin-listen + --signers-config + --membership-node-urls are
    // all provided. Drives the whole β flow on one POST; shares the libp2p
    // signing relay (signing_tx) + the membership-epoch collection channel
    // (_membership_epoch_tx) wired above.
    if let Some(addr) = cli.membership_admin_listen.clone() {
        match (
            signers_config.as_ref(),
            _membership_epoch_tx.clone(),
            _membership_apply_tx.clone(),
            app_state.signing_tx.clone(),
            _mrenclave_governance_tx.clone(),
            _spv_baseline_tx.clone(),
            _spv_baseline_apply_tx.clone(),
            _unl_policy_tx.clone(),
            _unl_status_tx.clone(),
        ) {
            (
                Some(cfg),
                Some(membership_epoch_tx),
                Some(membership_apply_tx),
                Some(signing_tx),
                Some(mrenclave_governance_tx),
                Some(spv_baseline_tx),
                Some(spv_baseline_apply_tx),
                Some(unl_policy_tx),
                Some(unl_status_tx),
            ) if !cli.membership_node_urls.is_empty() => {
                let escrow = crate::xrpl_signer::decode_xrpl_address(&escrow_address)
                    .context("--membership-admin-listen: escrow address must decode")?;
                let mut current_signers = Vec::with_capacity(cfg.signers.len());
                for s in &cfg.signers {
                    let aid = crate::xrpl_signer::decode_xrpl_address(&s.xrpl_address)
                        .with_context(|| {
                            format!("signers_config signer {} invalid r-address", s.xrpl_address)
                        })?;
                    current_signers.push((s.xrpl_address.clone(), hex::encode(aid)));
                }
                let admin_state = Arc::new(membership_admin::MembershipAdminState {
                    xrpl_url: cli.xrpl_url.clone(),
                    escrow,
                    escrow_r_address: escrow_address.clone(),
                    // `--enclave-url` ends in `/v1`; the membership_http admin paths
                    // re-add `/v1/admin/...`, so strip it to the bare base (else the
                    // epoch-digest GET hits `/v1/v1/...` → "Not found").
                    enclave_base: cli
                        .enclave_url
                        .trim_end_matches('/')
                        .trim_end_matches("/v1")
                        .trim_end_matches('/')
                        .to_string(),
                    // The roster (--membership-node-urls) declares the cluster;
                    // its COUNT is the expected ack count for the apply-broadcast.
                    cluster_size: cli.membership_node_urls.len(),
                    membership_epoch_tx,
                    membership_apply_tx,
                    signing_tx,
                    current_signers,
                    current_quorum: cfg.quorum as u32,
                    local_account_id: cfg
                        .local_signer
                        .as_ref()
                        .or(cfg.signers.first())
                        .and_then(|s| xrpl_signer::decode_xrpl_address(&s.xrpl_address).ok()),
                    mrenclave_governance_tx,
                    spv_baseline_tx,
                    spv_baseline_apply_tx,
                    unl_policy_tx,
                    unl_status_tx,
                    operator_capital_account_ids: operator_capital_account_ids.clone(),
                    // The shared roster authority (model B). Replaces the signers[]-derived list,
                    // which named enclave identities nobody can sign as.
                    authority: roster_authority.clone(),
                });
                tokio::spawn(async move {
                    if let Err(e) = membership_admin::spawn_admin_listener(addr, admin_state).await
                    {
                        error!("β membership admin listener exited: {e}");
                    }
                });
                info!("β membership-change admin listener configured");
            }
            _ => {
                warn!(
                    "--membership-admin-listen ignored: requires --signers-config + \
                     --membership-node-urls + the libp2p signing relay"
                );
            }
        }
    }

    // REQ-8 PRG-2 part 4/4 — Path A migration ceremony admin listener.
    // Spawned when --migrate-admin-listen + signers_config are both
    // provided. signers_config gates because delegation collection
    // needs a local pool-account signer; without one this node can't
    // contribute to its own M-of-N quorum.
    if let Some(addr) = cli.migrate_admin_listen.clone() {
        match path_a_delegation_tx.clone() {
            Some(delegation_tx) => {
                // path_a_http_client prepends "/v1/path-a/..." to the
                // base URL. cli.enclave_url already ends in "/v1"
                // (e.g. "https://localhost:9088/v1") for the other
                // pool/admin routes, so strip "/v1" + trailing slash
                // here to avoid building "/v1/v1/path-a/..." 404s.
                let strip_v1 = |s: &str| -> String {
                    s.trim_end_matches('/')
                        .trim_end_matches("/v1")
                        .trim_end_matches('/')
                        .to_string()
                };
                let admin_state = Arc::new(path_a_migrate_admin::AdminState {
                    path_a_delegation_tx: delegation_tx,
                    default_old_api_base: strip_v1(&cli.enclave_url),
                    default_new_api_base: "https://localhost:9089".into(),
                    own_enclave_base: strip_v1(&cli.enclave_url),
                    authority: roster_authority.clone(),
                });
                tokio::spawn(async move {
                    if let Err(e) =
                        path_a_migrate_admin::spawn_admin_listener(addr, admin_state).await
                    {
                        error!("migrate-state admin listener exited: {e}");
                    }
                });
                info!("migrate-state admin listener configured");
            }
            None => {
                warn!(
                    "--migrate-admin-listen ignored: requires --signers-config (Path A delegation \
                     needs a local pool-account signer for M-of-N quorum participation)"
                );
            }
        }
    }
    // Drop the unused delegation sender if no admin listener spawned.
    // The receive end was already wired into p2p.rs (when signers_config
    // was set), but without an admin endpoint nobody pushes onto the
    // sender — silent backpressure on a zero-traffic channel is fine.
    drop(path_a_delegation_tx);

    // Keep publish senders alive — DKG coordinator + future drivers
    // hold their own clones; dropping the originals here would close
    // the outbound gossipsub arms in p2p.rs.
    let _share_v2_pub_tx = share_v2_pub_tx;
    let _dkg_step_pub_tx = dkg_step_pub_tx;
    // Drop the peer-quote publish sender handle here: any configured
    // announcer holds its own clone, and unconfigured shards never needed it.
    drop(peer_quote_pub_tx);

    // Validator: apply inbound state events to the local ENCLAVE (F-3-R: funding and liquidation
    // must reach every enclave, not only the leader's) and to local PG (history).
    let validator_events_db = db.clone();
    let validator_perp = perp.clone();
    let _events_handle = tokio::spawn(async move {
        while let Some(event) = events_inbound_rx.recv().await {
            replicate_into_enclave(&validator_perp, &event);
            let Some(ref db) = validator_events_db else {
                continue;
            };
            match event {
                p2p::StateEvent::Deposit {
                    ref user_id,
                    ref amount,
                    ref tx_hash,
                    ledger_index,
                } => {
                    info!(user = %user_id, amount, "replicated deposit event");
                    db.insert_deposit(user_id, amount, tx_hash, ledger_index)
                        .await;
                }
                p2p::StateEvent::Funding {
                    rate_raw,
                    mark_raw,
                    index_raw,
                    timestamp,
                    ref payments,
                    ..
                } => {
                    info!(rate = rate_raw, "replicated funding event");
                    db.insert_funding_event(rate_raw, mark_raw, index_raw, timestamp)
                        .await;
                    for p in payments {
                        db.insert_funding_payment(
                            &p.user_id,
                            p.position_id,
                            &p.side,
                            p.payment,
                            rate_raw,
                            mark_raw,
                            timestamp,
                        )
                        .await;
                    }
                }
                p2p::StateEvent::Liquidation {
                    position_id,
                    ref user_id,
                    price,
                } => {
                    info!(pos = position_id, user = %user_id, "replicated liquidation event");
                    db.insert_liquidation(position_id, user_id, price).await;
                }
            }
        }
    });

    // Wire P2P signing relay
    if let Some(ref cfg) = signers_config {
        p2p_node.set_signing_channel(signing_rx);
        // REQ-8 PRG-2 part 4/4: wire the Path A migration ceremony
        // driver's delegation-collection channel into the same p2p
        // run-loop. The /admin/migrate-state endpoint owns the
        // sender (path_a_delegation_tx); receiver lives here.
        if let Some(rx) = path_a_delegation_rx_holder {
            p2p_node.set_path_a_delegation_channel(rx);
        }
        // β3.2b: same wiring for the membership-epoch collection channel.
        if let Some(rx) = membership_epoch_rx_holder {
            p2p_node.set_membership_epoch_channel(rx);
        }
        // β3.2b: and for the membership-apply broadcast channel (seal + confirm
        // applied on each node's OWN loopback enclave).
        if let Some(rx) = membership_apply_rx_holder {
            p2p_node.set_membership_apply_channel(rx);
        }
        // REQ-β3.2c-impl (D-1 PERSIST): give the p2p node the DB handle so it
        // retains the current membership tuple at each successful Seal/Bootstrap
        // apply — any in-sync node (including one restarted after the change) can
        // then serve a joining newcomer. Optional: no DB → retention disabled,
        // but seals still succeed (the enclave's sealed state stays canonical).
        if let Some(ref db_handle) = db {
            p2p_node.set_db_handle(db_handle.clone());
        }
        // β4 Thread B: the governance/repro bundle collection channel.
        if let Some(rx) = mrenclave_governance_rx_holder {
            p2p_node.set_mrenclave_governance_channel(rx);
        }
        // #131 AC-BASE-2″ P2-c: the SPV backing-gate collection channel.
        if let Some(rx) = spv_baseline_rx_holder {
            p2p_node.set_spv_baseline_channel(rx);
        }
        // #131 AC-BASE-2″ P2-c: the SPV baseline APPLY-broadcast channel (every node
        // seals its own custody floor, not just the leader).
        if let Some(rx) = spv_baseline_apply_rx_holder {
            p2p_node.set_spv_baseline_apply_channel(rx);
        }
        // #131 §6: the UNL policy collection channel.
        if let Some(rx) = unl_status_rx_holder {
            p2p_node.set_unl_status_channel(rx);
        }
        if let Some(rx) = unl_policy_rx_holder {
            p2p_node.set_unl_policy_channel(rx);
        }
        if let Some(ref local) = cfg.local_signer {
            // X-C1 condition C2 (perp RESP-5): enforce loopback on the
            // enclave URL the signing relay will hit. signers_config is
            // a JSON file an attacker with shell access can tamper —
            // without this check, a tampered config could redirect
            // /pool/sign HTTP requests to a remote attacker host that
            // mints arbitrary signatures.
            crate::http_helpers::ensure_loopback_url(&local.enclave_url)
                .context("X-C1 C2: signers_config local_signer.enclave_url must be loopback")?;
            p2p_node.set_local_signer(p2p::LocalSigner {
                enclave_url: local.enclave_url.clone(),
                address: local.address.clone(),
                session_key: local.session_key.clone(),
                compressed_pubkey: local.compressed_pubkey.clone(),
                xrpl_address: local.xrpl_address.clone(),
            });
        } else if let Some(first) = cfg.signers.first() {
            // X-C1 C2: same loopback check on the fallback path. cli.enclave_url
            // already goes through PerpClient::new ensure_loopback_url, but
            // assert here so the property holds at this site too.
            crate::http_helpers::ensure_loopback_url(&cli.enclave_url)
                .context("X-C1 C2: --enclave-url must be loopback for signing relay")?;
            p2p_node.set_local_signer(p2p::LocalSigner {
                enclave_url: cli.enclave_url.clone(),
                address: first.address.clone(),
                session_key: first.session_key.clone(),
                compressed_pubkey: first.compressed_pubkey.clone(),
                xrpl_address: first.xrpl_address.clone(),
            });
        }
        // X-C1: the escrow address in signers-config tells the P2P node
        // which Account a signing request is allowed to draw from. Without
        // it every incoming request would fail the policy check.
        if !cfg.escrow_address.is_empty() {
            p2p_node.set_escrow_address(cfg.escrow_address.clone());
        } else {
            warn!("X-C1: signers-config has no escrow_address — all incoming P2P signing requests will be rejected");
        }

        // This node's cosigner config: its OWN --xrpl-url is the source the §6
        // UNL-policy cosigner reads its own validated ledger from before endorsing a
        // proposed freshness anchor (Q-UNL-4). #131 R-1: this used to be gated on
        // --rlusd-issuer because the retired scalar baseline hashed the issuer. That
        // coupling is gone — a node with no RLUSD issuer configured must still cosign
        // UNL policy, so gate only on the escrow being known.
        if !cfg.escrow_address.is_empty() {
            p2p_node.set_cosigner_config(p2p::NodeCosignerConfig {
                escrow_r: cfg.escrow_address.clone(),
                xrpl_endpoint: cli.xrpl_url.clone(),
            });
        } else {
            warn!("signers-config has no escrow_address — this node will not cosign");
        }
    }

    // Forward trade batches to P2P — only when sequencer
    let is_seq_fwd = is_sequencer.clone();
    let _fwd_handle = tokio::spawn(async move {
        while let Some(batch) = trade_batch_rx.recv().await {
            if is_seq_fwd.load(Ordering::Relaxed) {
                if let Err(e) = pub_tx.send(batch).await {
                    warn!("failed to forward batch to P2P: {:#}", e);
                }
            }
        }
    });

    // Member peers: parsed strictly — a malformed id stops startup rather than silently shrinking the set.
    let members = match &cli.member_peers {
        Some(m) => p2p::parse_member_peers(m).context("--member-peers")?,
        None => Vec::new(),
    };
    p2p_node.set_member_peers(members.clone());
    // Peers' delegation / governance / repro signing requests are signed only under this node's
    // operator approval, given on the log admin listener (--log-propose-listen) below.
    let (approvals_book, approved_signing_rx) = signing_approvals::SigningApprovals::new();
    p2p_node.set_signing_approvals(approvals_book.clone(), approved_signing_rx);

    // #225 E4: in log mode the deposit scanner pools its proofs here and the producing leader carries
    // them into the log; None (legacy mode) keeps the direct deposit ecall.
    let mut log_deposit_pool: Option<log_deposit::SharedPool> = None;
    // #225 E6: in log mode the withdrawal sweep pools its settle proofs here for the producer.
    let mut log_settle_pool: Option<log_withdraw::SharedSettlePool> = None;
    // The validations buffer, made here so the log producer's E2 (the XCLK proof of S) reads the same
    // buffer the collectors below fill (they run only when a driver that needs them is on).
    let validation_buffer =
        std::sync::Arc::new(std::sync::Mutex::new(deposit_spv::ValidationBuffer::new()));
    // The replicated log: decided BEFORE any peer is dialled. An enclave in log mode with this node
    // missing member peers, the log store or a local signer is a refusal to start (election and signing
    // are open to any peer without member peers).
    {
        use crate::log_node::{LogConfig, Setup};
        let log_client = log_client::LogClient::new(&cli.enclave_url)?;
        let signer = p2p_node
            .local_signer()
            .map(|s| (s.address.clone(), s.session_key.clone()));
        // #282: this node's member key, so a batch it built before a restart of this process is still
        // cosigned (without it the key is learned from this node's next commit)
        let own_member_key: Option<[u8; 33]> = p2p_node
            .local_signer()
            .and_then(|s| hex::decode(s.compressed_pubkey.trim_start_matches("0x")).ok())
            .and_then(|b| b.try_into().ok());
        let cfg = LogConfig {
            member_peers: !members.is_empty(),
            store_dir: cli.log_store_dir.is_some(),
            signer: signer.is_some(),
            vault: cli.vault_mm || cli.vault_dn,
        };
        let probe = log_node::probe_at_startup(&log_client, 60, Duration::from_secs(2)).await?;
        match log_node::startup_decision(&probe, &cfg)? {
            Setup::Follow => {
                let dir = cli
                    .log_store_dir
                    .clone()
                    .expect("checked by startup_decision");
                let (account_id, key_hex) = signer.expect("checked by startup_decision");
                let session_key: [u8; 32] = hex::decode(&key_hex)
                    .ok()
                    .and_then(|b| b.try_into().ok())
                    .context("the local signer's session key is not 32-byte hex")?;
                // The view compare counts this node among the members, so it must be in the list.
                anyhow::ensure!(
                    members.contains(&p2p_node.peer_id),
                    "--member-peers must list every member, this node ({}) included",
                    p2p_node.peer_id
                );
                let store = log_store::LogStore::open(&dir).context("opening the log store")?;
                // 10d-1b: the election's durable (term, voted_for) lives NEXT TO the store directory
                // (the store refuses unknown files): <log-store-dir>.term
                let term_path = {
                    let mut t = dir.components().as_path().to_path_buf().into_os_string();
                    t.push(".term");
                    std::path::PathBuf::from(t)
                };
                let election_setup: log_node::ElectionSetup = (
                    log_election::ElectionCfg::new(
                        p2p_node.peer_id,
                        members.clone(),
                        u32::from(cli.priority),
                    ),
                    Box::new(log_election::FileTermStore::new(term_path.clone())),
                );
                info!(term_file = %term_path.display(), "replicated log: election term store");
                let (in_tx, in_rx) = tokio::sync::mpsc::channel(256);
                let (out_tx, out_rx) = tokio::sync::mpsc::channel(256);
                p2p_node.enable_log_transport(dir.clone(), in_tx, out_rx)?;
                // 10d-1c: the election runs in its own task, fed straight by the transport
                let (el_tx, el_rx) = tokio::sync::mpsc::channel(256);
                p2p_node.enable_election(el_tx)?;
                p2p_node.report_drops_to(log_health.clone());
                let (election_link, election_task) = log_node::election_pair(election_setup, el_rx);
                // 10d-1c: the producer's queue; the API takes owner-signed orders into it while this
                // node is the producing leader (503 otherwise)
                let (prod_tx, prod_rx) = tokio::sync::mpsc::channel(1024);
                if log_api_cell
                    .set(log_api::LogApi {
                        queue: prod_tx,
                        leadership: election_link.leadership.clone(),
                        wall_ripple_secs,
                        reply_timeout: Duration::from_secs(15),
                        store_dir: dir.clone(),
                        reads: Arc::new(log_client.clone()),
                        health: log_health.clone(),
                        // E5: withdrawals need the signers and the p2p co-sign relay; without them
                        // the route is refused before anything is reserved
                        withdraw: match (
                            app_state.signers_config.clone(),
                            app_state.signing_tx.clone(),
                        ) {
                            (Some(signers), Some(signing_tx)) => Some(log_withdraw::LogWithdraw {
                                escrow: escrow_address.clone(),
                                quorum: signers.quorum,
                                chain: Arc::new(log_withdraw::XrplChain {
                                    xrpl_url: cli.xrpl_url.clone(),
                                    escrow: escrow_address.clone(),
                                    perp: PerpClient::new(&cli.enclave_url)?,
                                }),
                                payout: Arc::new(log_withdraw::RelayPayout {
                                    signers,
                                    signing_tx,
                                    xrpl_url: cli.xrpl_url.clone(),
                                    retry: Duration::from_secs(5),
                                }),
                            }),
                            _ => {
                                warn!("replicated log: no signers / signing relay; POST /v1/withdraw is refused");
                                None
                            }
                        },
                    })
                    .is_err()
                {
                    anyhow::bail!("the log API was already set up");
                }
                // The head's mark pin: a head loaded from state saved before the mark bound needs
                // its pin seeded from the head batch before this node can lead or apply.
                {
                    let seed_client = log_client::LogClient::new(&cli.enclave_url)?;
                    let seed_src = log_seed_pin::StoreAndPeers {
                        store_dir: dir.clone(),
                        net: log_node::NetAdapter {
                            tx: out_tx.clone(),
                            fetch_timeout: Duration::from_secs(15),
                        },
                    };
                    let seed_peers: Vec<_> = members
                        .iter()
                        .copied()
                        .filter(|p| *p != p2p_node.peer_id)
                        .collect();
                    tokio::spawn(async move {
                        log_seed_pin::run(
                            &seed_client,
                            &seed_src,
                            seed_peers,
                            Duration::from_secs(15),
                        )
                        .await;
                    });
                }
                tokio::spawn(log_node::run_election(
                    election_task,
                    std::sync::Arc::new(log_node::NetAdapter {
                        tx: out_tx.clone(),
                        fetch_timeout: Duration::from_secs(15),
                    }),
                    log_health.clone(),
                ));
                // D11.3: answer the other members' rejoin head-report requests from this enclave.
                let (ask_tx, ask_rx) = tokio::sync::mpsc::channel(8);
                p2p_node.enable_head_reports(ask_tx)?;
                let reporter = log_node::EnclaveAdapter {
                    client: log_client::LogClient::new(&cli.enclave_url)?,
                    account_id: account_id.clone(),
                    session_key,
                };
                let cosign_book = log_follower::CosignBook::default();
                tokio::spawn(log_node::serve_head_reports(
                    reporter,
                    ask_rx,
                    cosign_book.clone(),
                ));
                // Retiring an uncertified batch: answer the other members' NACK requests from this
                // enclave (it alone decides whether it may sign one).
                let (nack_tx, nack_rx) = tokio::sync::mpsc::channel(4);
                p2p_node.enable_nack_serve(nack_tx)?;
                // #282 (b): the follower's witness book, read by the NACK server
                let witness_book = log_follower::WitnessBook::default();
                tokio::spawn(log_node::serve_nacks(
                    log_node::EnclaveAdapter {
                        client: log_client::LogClient::new(&cli.enclave_url)?,
                        account_id: account_id.clone(),
                        session_key,
                    },
                    nack_rx,
                    witness_book.clone(),
                ));
                // O-c: serve the other members' state-transfer requests from this enclave (never while
                // this node is the producing leader).
                let (xfer_tx, xfer_rx) = tokio::sync::mpsc::channel(4);
                p2p_node.enable_xfer_serve(xfer_tx)?;
                {
                    let sender = log_node::EnclaveAdapter {
                        client: log_client::LogClient::new(&cli.enclave_url)?,
                        account_id: account_id.clone(),
                        session_key,
                    };
                    let leadership = election_link.leadership.clone();
                    let store_dir = dir.clone();
                    tokio::spawn(async move {
                        log_xfer::serve(
                            &sender,
                            store_dir,
                            move || leadership.borrow().producing,
                            xfer_rx,
                        )
                        .await
                    });
                }
                let deposit_pool: log_deposit::SharedPool = Default::default();
                log_deposit_pool = Some(deposit_pool.clone());
                let settle_pool: log_withdraw::SharedSettlePool = Arc::new(std::sync::Mutex::new(
                    log_withdraw::SettlePool::new(cli.log_wd_kind5),
                ));
                if cli.log_wd_kind5 {
                    info!("replicated log: withdrawal settle kind 5 (R-f) is ON (--log-wd-kind5)");
                } else {
                    warn!(
                        "replicated log: withdrawal settle kind 5 (R-f) is OFF; a Payment included with \
                         a tec result is left to an operator (enable --log-wd-kind5 once every member \
                         runs an R-f-capable enclave)"
                    );
                }
                log_settle_pool = Some(settle_pool.clone());
                {
                    // Kind 5 also needs this node's enclave to report the capability; it is re-read
                    // so an enclave swap (Path-A) turns it on or off without an orch restart.
                    let pool = settle_pool.clone();
                    let client = log_client.clone();
                    let flag = cli.log_wd_kind5;
                    tokio::spawn(async move {
                        let mut first = true;
                        let mut last6: Option<bool> = None;
                        loop {
                            match client.wd_settle_caps().await {
                                Ok((cap, cap6)) => {
                                    let changed = pool
                                        .lock()
                                        .map(|mut p| {
                                            p.set_enclave_kind6(cap6);
                                            p.set_enclave_kind5(cap)
                                        })
                                        .unwrap_or(false);
                                    // kind 6 rides the kind-5 flag; its own line when the reading changes
                                    if flag && cap && last6.replace(cap6) != Some(cap6) {
                                        if cap6 {
                                            info!("replicated log: this enclave reports wd_settle_kind6; kind 6 (R-f proven historically) is offered once kind 5 is on and every member reports kind 6 too");
                                        } else {
                                            warn!("replicated log: this enclave does not report capabilities.wd_settle_kind6; kind 6 (R-f proven historically) stays off and an R-f that needs the historical form stays pending");
                                        }
                                    }
                                    if changed || std::mem::take(&mut first) {
                                        let on = log_withdraw::kind5_enabled(flag, cap);
                                        if on {
                                            info!("replicated log: the flag is on and this enclave reports wd_settle_kind5; kind 5 (R-f) is offered once every member reports it too");
                                        } else if flag {
                                            warn!("replicated log: --log-wd-kind5 is on but this enclave does not report capabilities.wd_settle_kind5; kind 5 stays off");
                                        } else {
                                            info!("replicated log: kind 5 (R-f) not in use");
                                        }
                                    }
                                }
                                Err(e) => warn!(
                                    "replicated log: cannot read the enclave's kind-5/6 capabilities (the last read ages out after {}s, then kinds 5 and 6 are off): {e}",
                                    log_withdraw::CAPS_MAX_AGE.as_secs()
                                ),
                            }
                            tokio::time::sleep(log_withdraw::CAPS_EVERY).await;
                        }
                    });
                }
                {
                    // upgrade tooling: read the enclave staged in the free slot (and this node's own
                    // MRENCLAVE with it) for the cut preflight's crossing rule; a failed read is
                    // recorded as such (fail-closed: crossing rows block)
                    let staged = cli
                        .log_staged_enclave_url
                        .clone()
                        .or_else(|| log_cut::staged_base(&cli.enclave_url));
                    match staged {
                        None => warn!(
                            "replicated log: no free enclave slot known (--enclave-url is not on 9088/9089 and no --log-staged-enclave-url): a landed withdrawal never crosses an upgrade cut"
                        ),
                        Some(base) => {
                            let own = log_client.clone();
                            let health = log_health.clone();
                            match log_client::LogClient::new(&base) {
                                Err(e) => warn!(
                                    "replicated log: the staged enclave base {base} is not usable ({e:#}); a landed withdrawal never crosses an upgrade cut"
                                ),
                                Ok(new) => {
                                    info!("replicated log: the free slot for an upgrade's NEW enclave is {base}");
                                    tokio::spawn(async move {
                                        loop {
                                            let read = match (new.version_kind6().await, own.mrenclave().await) {
                                                (Ok((m, k6)), Ok(o)) => Ok((m, o, k6)),
                                                (Err(e), _) => Err(format!("{e}")),
                                                (_, Err(e)) => Err(format!("own enclave: {e}")),
                                            };
                                            health.record_staged(&base, read);
                                            tokio::time::sleep(log_withdraw::CAPS_EVERY).await;
                                        }
                                    });
                                }
                            }
                        }
                    }
                }
                let same_platform = cli.log_xfer_same_platform;
                let peers = log_node::other_members(&members, &p2p_node.peer_id);
                // kind 5 also waits for every other member's capability claim (log gossip)
                if let Ok(mut p) = settle_pool.lock() {
                    p.set_members(peers.clone());
                }
                let mut follower = log_follower::Follower::new(
                    log_follower::FollowerCfg::default(),
                    log_node::other_members(&members, &p2p_node.peer_id),
                    store,
                );
                if let Some(k) = own_member_key {
                    follower.set_own_key(k);
                }
                follower.set_witness_book(witness_book);
                follower.set_cosign_book(cosign_book);
                log_health.set_mode("follow");
                // #199: the legacy UNL record's window gates nothing in log mode
                clock_health
                    .log_mode
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                let health = log_health.clone();
                let views = log_view::ViewBook::new(p2p_node.peer_id, members.clone(), 256);
                let me = p2p_node.peer_id;
                let xrpl = log_node::XrplHttp {
                    http: reqwest::Client::builder()
                        .timeout(Duration::from_secs(10))
                        .build()
                        .context("building the XRPL client")?,
                    url: cli.xrpl_url.clone(),
                };
                let quotes = log_node::SignedTestQuotes {
                    keys_path: std::env::var("PRICE_PUBLISHER_KEYS").ok(),
                    http: reqwest::Client::builder()
                        .timeout(Duration::from_secs(5))
                        .build()
                        .context("building the price client")?,
                    network_id: NETWORK_ID_TESTNET,
                    market_id: SIGNED_PRICE_MARKET_ID,
                    cache: std::sync::Mutex::new(None),
                    max_age: Duration::from_secs(2),
                };
                // upgrade tooling: the operator's quiesce flag for this node's producer
                let quiesce = Arc::new(log_quiesce::Quiesce::new(cli.log_start_quiesced));
                if cli.log_start_quiesced {
                    warn!("replicated log: starting QUIESCED (--log-start-quiesced); resume on the log admin listener");
                }
                // #225 G5: the set-change proposal route (off without --log-propose-listen), and on the
                // same operator-only listener the upgrade tooling: quiesce/resume and the E9 allowlist
                // proposal (build, then propose with the offline governance signature)
                let (drop_tx, drop_rx) = tokio::sync::mpsc::channel(4);
                let mut drop_rx = Some(drop_rx);
                // #225 E2: an owner-signed dial change held for this node's producer (route below)
                let owner_dial_slot = unl_e2::OwnerDialSlot::default();
                let escrow_id = crate::xrpl_signer::decode_xrpl_address(&escrow_address)
                    .context("the escrow address must decode")?;
                let propose_rx = match cli.log_propose_listen.clone() {
                    Some(addr) => {
                        let (tx, rx) = tokio::sync::mpsc::channel(16);
                        let allow = Arc::new(log_allowlist::AllowlistAdmin {
                            escrow: crate::xrpl_signer::decode_xrpl_address(&escrow_address)
                                .context("the escrow address must decode")?,
                            escrow_r: escrow_address.clone(),
                            status: Arc::new(log_client::LogClient::new(&cli.enclave_url)?),
                            context: Arc::new(log_client::LogClient::new(&cli.enclave_url)?),
                            collector: _mrenclave_governance_tx.clone().map(|t| {
                                Arc::new(
                                    mrenclave_governance::LibP2PGovernanceBundleCollector::new(t),
                                )
                                    as Arc<dyn mrenclave_governance::GovernanceBundleCollector>
                            }),
                            propose: tx.clone(),
                        });
                        let dials = Arc::new(log_unl_dials::DialAdmin {
                            escrow: escrow_id,
                            escrow_r: escrow_address.clone(),
                            trust: Arc::new(log_client::LogClient::new(&cli.enclave_url)?),
                            context: Arc::new(log_client::LogClient::new(&cli.enclave_url)?),
                            authority: gov_authority::GovAuthority::baked(),
                            slot: owner_dial_slot.clone(),
                        });
                        // This surface carries no credential layer: its CLI callers (log-quiesce,
                        // log-resume, log-proposals-drop, the allowlist / UNL-dial builders,
                        // signing-approve / signing-pending) send
                        // unsigned requests, and the OS socket permission (0600 in a 0700 dir) is
                        // the control. A loopback TCP port has no such control (any local process,
                        // an SSRF), so it is refused here rather than served unauthenticated.
                        admin_listen::require_socket(
                            "log-propose-listen",
                            &addr,
                            "a loopback TCP port would leave quiesce/resume/drop and the set-change \
                             proposals unauthenticated",
                        )?;
                        let router = log_propose::router(tx)
                            .merge(log_quiesce::router(quiesce.clone()))
                            .merge(log_propose::drop_router(drop_tx))
                            .merge(log_allowlist::router(allow))
                            .merge(log_unl_dials::router(dials))
                            .merge(signing_approvals::router(approvals_book.clone()));
                        tokio::spawn(async move {
                            if let Err(e) = admin_listen::serve_admin(
                                "log-propose-listen",
                                &addr,
                                router,
                                "log propose",
                            )
                            .await
                            {
                                error!("log propose listener exited: {e:#}");
                            }
                        });
                        Some(rx)
                    }
                    None => {
                        drop_rx = None;
                        None
                    }
                };
                // #225 E2: the anchor-only re-anchor. The member quorum is gathered through the #131 §6
                // collector on the log domain (needs the signing relay: a local signer); the proof of S
                // comes from the validations buffer.
                let e2_collector = _unl_policy_tx
                    .clone()
                    .map(|tx| log_node::LogPolicyCollector {
                        collector: unl_policy::LibP2PUnlPolicyCollector::new(tx),
                        members: members.len(),
                    });
                if e2_collector.is_none() {
                    warn!("replicated log: no signing relay on this node; it will not produce E2 re-anchors");
                }
                let e2_min_signers = members.len() / 2 + 1;
                let e2_proofs = log_node::BufferedXclk {
                    http: reqwest::Client::builder()
                        .timeout(Duration::from_secs(10))
                        .build()
                        .context("building the XCLK client")?,
                    urls: attested_clock::split_urls(
                        "XRPL_RPC_URL",
                        &[
                            "https://s.altnet.rippletest.net:51234",
                            "https://clio.altnet.rippletest.net:51234",
                            "https://testnet.xrpl-labs.com",
                        ],
                    ),
                    buffer: validation_buffer.clone(),
                };
                let manifests = log_node::VlManifests {
                    http: reqwest::Client::builder()
                        .timeout(Duration::from_secs(10))
                        .build()
                        .context("building the validator-list client")?,
                    url: std::env::var("XRPL_VL_URL")
                        .unwrap_or_else(|_| "https://vl.altnet.rippletest.net".to_string()),
                };
                let allowlist_reader = log_client::LogClient::new(&cli.enclave_url)?;
                let owner_context = log_client::LogClient::new(&cli.enclave_url)?;
                tokio::spawn(async move {
                    let enclave = log_node::EnclaveAdapter {
                        client: log_client,
                        account_id,
                        session_key,
                    };
                    let net = log_node::NetAdapter {
                        tx: out_tx,
                        fetch_timeout: Duration::from_secs(15),
                    };
                    let parts = log_node::LoopParts {
                        enclave: &enclave,
                        net: &net,
                        xrpl: &xrpl,
                        health: &health,
                        me,
                        tick: Duration::from_secs(1),
                        rejoin_enclave: &enclave,
                        rejoin_net: &net,
                        peers,
                        election: Some(election_link),
                        producer: Some(log_node::ProducerParts {
                            enclave: &enclave,
                            quotes: &quotes,
                            queue: prod_rx,
                            market_id: SIGNED_PRICE_MARKET_ID,
                            busy: Duration::from_millis(200),
                            idle: Duration::from_secs(10),
                            wall_ripple_secs,
                            manifests: Some(&manifests),
                            e1_refresh: Duration::from_secs(60),
                            deposits: Some(deposit_pool),
                            withdrawals: Some(settle_pool),
                            e2: e2_collector.as_ref().map(|q| log_node::E2Parts {
                                trust: &enclave,
                                proofs: &e2_proofs,
                                quorum: q,
                                min_signers: e2_min_signers,
                                every: Duration::from_secs(600),
                                owner: Some(log_node::OwnerParts {
                                    slot: owner_dial_slot.clone(),
                                    escrow: escrow_id,
                                    context: &owner_context,
                                    authority: gov_authority::GovAuthority::baked(),
                                }),
                            }),
                        }),
                        xfer: Some(log_node::XferParts {
                            enclave: &enclave,
                            net: &net,
                            same_platform,
                            backoff: Duration::from_secs(30),
                            retry: Duration::from_secs(5),
                        }),
                        proposals: propose_rx,
                        proposal_drops: drop_rx,
                        quiesce,
                        allowlist: Some(&allowlist_reader),
                        trust: Some(&enclave),
                    };
                    let gate = log_sync::SyncGate::new(log_sync::SyncCfg::default());
                    log_node::run_follower(follower, views, gate, in_rx, parts).await;
                });
                info!("replicated log: follower running");
            }
            Setup::Legacy => {
                log_health.set_mode("legacy");
                tokio::spawn(async move {
                    log_node::watch_for_log_mode(&log_client, Duration::from_secs(5)).await;
                    error!(
                        "the enclave entered replicated-log mode but this node is not configured for it \
                         (--member-peers, --log-store-dir, local signer); stopping"
                    );
                    std::process::exit(78);
                });
            }
        }
    }

    // Connect to peers
    if let Some(peers_str) = &cli.p2p_peers {
        for peer in peers_str.split(',') {
            let peer = peer.trim();
            if !peer.is_empty() {
                match p2p_node.dial(peer) {
                    Ok(_) => info!(peer = %peer, "dialing P2P peer"),
                    Err(e) => warn!(peer = %peer, "failed to dial: {:#}", e),
                }
            }
        }
    }

    info!(
        priority = cli.priority,
        initial_role = if cli.priority == 0 { "sequencer" } else { "validator" },
        peer_id = %p2p_node.peer_id,
        "P2P started"
    );

    // Start election state machine
    let (role_tx, mut role_rx) = tokio::sync::watch::channel(if cli.priority == 0 {
        election::Role::Sequencer
    } else {
        election::Role::Validator
    });
    // O-H3: leader-tracking watch channel, consumed by the validator
    // replay task to gate `batch.sequencer_id` against the currently
    // elected leader (replaces trust-on-first-use).
    let (leader_tx, leader_rx) = tokio::sync::watch::channel::<Option<String>>(None);
    let election_config = election::ElectionConfig {
        our_peer_id: p2p_node.peer_id.to_string(),
        our_priority: cli.priority,
        heartbeat_interval: election::HEARTBEAT_INTERVAL,
        heartbeat_timeout: election::HEARTBEAT_TIMEOUT,
        // Priority 0 takes over at 15 s, priority 1 at 20 s, priority 2 at 25 s (liveness only).
        takeover_stagger: election::TAKEOVER_STAGGER,
    };
    let mut election_state = election::ElectionState::new(
        election_config,
        election_outbound_tx,
        election_inbound_rx,
        role_tx,
        leader_tx,
    );
    // Follower reserve failover rule (auditor 2026-11-10): with the withdrawal reconcile on,
    // this node may lead only while its enclave holds every withdrawal that has landed.
    // Starts NOT caught up (fail-closed) until the first check; lifted only for an enclave
    // that predates the pending listing.
    if withdrawal_journal.is_some() {
        let (caught_tx, caught_rx) = tokio::sync::watch::channel(false);
        let xrpl_http =
            attested_clock::split_urls("XRPL_RPC_URL", &["https://s.altnet.rippletest.net:51234"])
                .into_iter()
                .next()
                .unwrap_or_else(|| "https://s.altnet.rippletest.net:51234".to_string());
        tokio::spawn(withdrawal_catchup::run_caught_up_check(
            perp.clone(),
            xrpl_http,
            escrow_address.clone(),
            caught_tx,
            15,
        ));
        election_state = election_state.with_caught_up_gate(caught_rx);
        info!("withdrawal catch-up gate ENABLED — leadership requires every landed withdrawal");
    }
    let _election_handle = tokio::spawn(async move {
        election_state.run().await;
    });

    // Clone role_rx for singletons before the watcher consumes it
    let role_rx_vault_mm = role_rx.clone();
    let role_rx_vault_dn = role_rx.clone();

    // Role change watcher — flips is_sequencer AtomicBool, and on demotion
    // cancels the vault's resting orders. The vault singleton aborts the MM
    // loop on demotion but leaves its last-placed ladder resting in this
    // node's now-stale in-memory book; cancelling it keeps a demoted
    // ex-sequencer from serving a fossil ladder (cluster read-consistency,
    // task #113). vault_users is empty when no vault singleton runs here.
    let is_seq_watcher = is_sequencer.clone();
    let watcher_state = app_state.clone();
    let vault_users = vault_mm::enabled_vault_user_ids(cli.vault_mm, cli.vault_dn);
    let _role_handle = tokio::spawn(async move {
        while role_rx.changed().await.is_ok() {
            let new_role = *role_rx.borrow();
            match new_role {
                election::Role::Sequencer => {
                    info!("ROLE CHANGE → Sequencer");
                    is_seq_watcher.store(true, Ordering::Relaxed);
                }
                election::Role::Validator => {
                    info!("ROLE CHANGE → Validator");
                    is_seq_watcher.store(false, Ordering::Relaxed);
                    for user in &vault_users {
                        let cancelled = watcher_state.engine.cancel_all(user).await;
                        if !cancelled.is_empty() {
                            info!(
                                user = %user,
                                cancelled = cancelled.len(),
                                "demotion: cancelled vault orders (fossil cleanup)"
                            );
                        }
                    }
                }
            }
        }
    });

    // P2P event loop
    let _p2p_handle = tokio::spawn(async move {
        p2p_node.run().await;
    });

    // Validator: replay received batches from sequencer via P2P
    let is_seq_validator = is_sequencer.clone();
    let validator_perp = PerpClient::new(&cli.enclave_url)?;
    let validator_db = app_state.db.clone();
    let validator_leader_rx = leader_rx.clone();
    let validator_replication = replication_health.clone();
    let validator_clock = clock_health.clone();
    // A vault quote carries no user signature, so the only thing standing between a
    // sequencer-invented "vault" order and our state is which vaults WE are configured to
    // run. Empty here means every ProtocolVault order in a batch is refused.
    let validator_vault_users = vault_mm::enabled_vault_user_ids(cli.vault_mm, cli.vault_dn);
    let _validator_handle = tokio::spawn(async move {
        let mut last_seq: u64 = 0;
        // O-H2: per-sequencer mismatch counter. Exposed via tracing events
        // tagged `metric = "state_hash_mismatches_total"` so log scrapers
        // can alert on a compromised or buggy sequencer.
        let mut state_hash_mismatches: std::collections::HashMap<String, u64> =
            std::collections::HashMap::new();
        // A replay that FAILS means this validator's enclave state has diverged from the
        // sequencer's and cannot know it. Until now that was a bare `warn!` — invisible to
        // anything but a human reading logs, which is the worst place for a divergence
        // signal to live. Counted here and emitted under `metric =
        // "replay_failures_total"`, the same shape as the mismatch counter above, so a
        // scraper can alert on it.
        //
        // This does NOT close the replication gap (`docs/trust-gaps-before-production.en.md`
        // §Gap 2, private enclave repo). It stops the gap being SILENT, which is a
        // different and much cheaper thing. Spec: `docs/audit/REQ-validator-replica-
        // completeness.md` Q4, same private repo.
        let mut replay_failures: std::collections::HashMap<String, u64> =
            std::collections::HashMap::new();
        let mut replay_ok_total: u64 = 0;
        while let Some((batch, src_peer)) = batch_rx.recv().await {
            if is_seq_validator.load(Ordering::Relaxed) {
                continue; // sequencer doesn't replay its own batches
            }

            let total_fills: usize = batch.orders.iter().map(|o| o.fills.len()).sum();

            // O-H3: bind the batch's AUTHENTICATED gossip origin (src_peer) to the elected
            // leader; the self-declared sequencer_id field alone is forgeable by any meshed peer.
            // Decision extracted to `leader_gate` so the binding is unit-tested, not review-only.
            let elected_snapshot = validator_leader_rx.borrow().clone();
            match leader_gate::leader_gate_decision(
                src_peer.as_deref(),
                elected_snapshot.as_deref(),
                &batch.sequencer_id,
            ) {
                leader_gate::LeaderGate::Accept => {}
                leader_gate::LeaderGate::NoLeader => {
                    warn!(
                        got = %batch.sequencer_id,
                        seq = batch.seq_num,
                        "no elected leader yet — ignoring batch"
                    );
                    continue;
                }
                leader_gate::LeaderGate::NotLeader => {
                    warn!(
                        elected = elected_snapshot.as_deref().unwrap_or(""),
                        authed_source = src_peer.as_deref().unwrap_or(""),
                        claimed = %batch.sequencer_id,
                        seq = batch.seq_num,
                        "O-H3: batch publisher is not the elected leader — ignoring"
                    );
                    continue;
                }
                leader_gate::LeaderGate::Unsigned => {
                    warn!(
                        elected = elected_snapshot.as_deref().unwrap_or(""),
                        seq = batch.seq_num,
                        "O-H3: batch has no authenticated publisher (unsigned) — ignoring"
                    );
                    continue;
                }
                leader_gate::LeaderGate::FieldMismatch => {
                    warn!(
                        elected = elected_snapshot.as_deref().unwrap_or(""),
                        claimed = %batch.sequencer_id,
                        seq = batch.seq_num,
                        "sequencer_id field disagrees with the authenticated publisher — ignoring"
                    );
                    continue;
                }
            }

            info!(
                seq = batch.seq_num,
                orders = batch.orders.len(),
                fills = total_fills,
                hash = %batch.state_hash,
                "replaying batch from sequencer"
            );

            // Check sequence ordering
            if batch.seq_num != last_seq + 1 && last_seq > 0 {
                warn!(
                    expected = last_seq + 1,
                    got = batch.seq_num,
                    "batch sequence gap detected"
                );
            }
            last_seq = batch.seq_num;
            validator_replication
                .batches_seen
                .fetch_add(1, Ordering::Relaxed);
            validator_replication
                .last_batch_seq
                .store(batch.seq_num, Ordering::Relaxed);

            // O-H2: verify state_hash BEFORE any replay, and be precise about what this
            // does prove. Every input to the hash below — seq_num, the fills, the
            // timestamp — is a field of the batch the SEQUENCER sent, so recomputing it
            // proves the message arrived intact. It proves nothing about the sequencer's
            // honesty, because both sides of the comparison have the same author.
            //
            // The comment here used to say the check compared against "what we'd produce
            // locally", which is the one thing it cannot do: producing that locally would
            // mean re-running the matcher against the order flow, and validators never see
            // the order flow. Corrected 2026-09-25; the claim had outlived the code it
            // described. A mismatch still means skip — a corrupted batch would poison both
            // validator state and the trade-history PG row.
            {
                use sha2::{Digest, Sha256};
                let mut hasher = Sha256::new();
                hasher.update(batch.seq_num.to_le_bytes());
                for order in &batch.orders {
                    for fill in &order.fills {
                        hasher.update(fill.trade_id.to_le_bytes());
                        if let Ok(p) = fill.price.parse::<crate::types::FP8>() {
                            hasher.update(p.raw().to_le_bytes());
                        }
                        if let Ok(s) = fill.size.parse::<crate::types::FP8>() {
                            hasher.update(s.raw().to_le_bytes());
                        }
                    }
                }
                hasher.update(batch.timestamp.to_le_bytes());
                let local_hash = hex::encode(hasher.finalize());
                if local_hash != batch.state_hash {
                    let count = state_hash_mismatches
                        .entry(batch.sequencer_id.clone())
                        .and_modify(|c| *c += 1)
                        .or_insert(1);
                    validator_replication
                        .state_hash_mismatches
                        .fetch_add(1, Ordering::Relaxed);
                    error!(
                        metric = "state_hash_mismatches_total",
                        sequencer_id = %batch.sequencer_id,
                        value = *count,
                        expected = %batch.state_hash,
                        computed = %local_hash,
                        seq = batch.seq_num,
                        "STATE HASH MISMATCH — sequencer may be compromised; skipping replay"
                    );
                    continue;
                }
                info!(seq = batch.seq_num, "state hash verified");
            }

            // part-2 Q3/Q4 increment 2: independently verify the batch's close-time against
            // THIS node's OWN derived attested clock before folding its fills into our state.
            // The hash above only proves the message is intact (same author on both sides);
            // `timestamp` is a sequencer field, so a compromised sequencer could stamp a false
            // time to skew funding / liquidation. Refuse a batch whose time our own clock has
            // not reached -- fail-safe, the co-sign then cannot form on an unverified time.
            {
                let my_ripple = validator_clock.attested_close_time.load(Ordering::Relaxed);
                if crate::attested_clock::batch_time_skip(
                    batch.timestamp,
                    my_ripple,
                    &validator_replication.batch_time_divergences,
                    &batch.sequencer_id,
                    batch.seq_num,
                ) {
                    continue;
                }
            }

            // Replay each fill: open positions in local enclave
            // Batch-level timestamp is in seconds; trade rows want
            // milliseconds. This loses sub-second ordering between fills
            // in the same batch but is sufficient for historical display.
            let batch_timestamp_ms = batch.timestamp.saturating_mul(1000);
            for order in &batch.orders {
                // AUDIT part-2: do NOT replay an order this node cannot verify the user
                // actually placed. Replaying it would fold an unjustifiable input into our
                // own state — and our state is what we later refuse or agree to co-sign
                // with. Skipping is the fail-safe: our derived state diverges from a
                // cheating sequencer, which is exactly the outcome that protects funds.
                if let Err(why) = p2p::verify_replicated_order(order, &validator_vault_users) {
                    validator_replication
                        .unverified_orders
                        .fetch_add(1, Ordering::Relaxed);
                    error!(
                        metric = "unverified_orders_total",
                        sequencer_id = %batch.sequencer_id,
                        seq = batch.seq_num,
                        order_id = order.order_id,
                        user = %order.user_id,
                        "REFUSING TO REPLAY an order this node cannot verify: {}",
                        why
                    );
                    continue;
                }
                for fill in &order.fills {
                    // Determine maker/taker sides
                    let (taker_side, maker_side) = match fill.taker_side.as_str() {
                        "long" => ("long", "short"),
                        _ => ("short", "long"),
                    };

                    // Open taker position
                    if let Err(e) = validator_perp
                        .open_position(
                            &order.user_id,
                            taker_side,
                            &fill.size,
                            &fill.price,
                            order.leverage,
                        )
                        .await
                    {
                        let c = replay_failures
                            .entry(batch.sequencer_id.clone())
                            .and_modify(|c| *c += 1)
                            .or_insert(1);
                        validator_replication
                            .replay_failures
                            .fetch_add(1, Ordering::Relaxed);
                        error!(
                            metric = "replay_failures_total",
                            sequencer_id = %batch.sequencer_id,
                            value = *c,
                            replayed_ok = replay_ok_total,
                            leg = "taker",
                            trade_id = fill.trade_id,
                            user = %order.user_id,
                            "REPLAY FAILED — this validator's enclave state has diverged from the sequencer's: {:#}",
                            e
                        );
                    } else {
                        replay_ok_total += 1;
                        validator_replication
                            .replays_ok
                            .fetch_add(1, Ordering::Relaxed);
                    }

                    // Open maker position
                    if let Err(e) = validator_perp
                        .open_position(
                            &fill.maker_user_id,
                            maker_side,
                            &fill.size,
                            &fill.price,
                            order.leverage,
                        )
                        .await
                    {
                        let c = replay_failures
                            .entry(batch.sequencer_id.clone())
                            .and_modify(|c| *c += 1)
                            .or_insert(1);
                        validator_replication
                            .replay_failures
                            .fetch_add(1, Ordering::Relaxed);
                        error!(
                            metric = "replay_failures_total",
                            sequencer_id = %batch.sequencer_id,
                            value = *c,
                            replayed_ok = replay_ok_total,
                            leg = "maker",
                            trade_id = fill.trade_id,
                            user = %fill.maker_user_id,
                            "REPLAY FAILED — this validator's enclave state has diverged from the sequencer's: {:#}",
                            e
                        );
                    } else {
                        replay_ok_total += 1;
                        validator_replication
                            .replays_ok
                            .fetch_add(1, Ordering::Relaxed);
                    }

                    // Passive replication: every validator writes the same
                    // trade row its local sequencer would have written. The
                    // ON CONFLICT (trade_id, market) DO NOTHING clause in
                    // insert_trade makes this safe even when the batch
                    // loops back to its originating sequencer after a role
                    // change. See docs/vault-design-followup.md § B3.1.
                    if let Some(db) = &validator_db {
                        let (price_ok, size_ok) = (
                            fill.price.parse::<crate::types::FP8>(),
                            fill.size.parse::<crate::types::FP8>(),
                        );
                        if let (Ok(price), Ok(size)) = (price_ok, size_ok) {
                            db.insert_trade(
                                fill.trade_id,
                                "XRP-USD-PERP",
                                fill.maker_order_id,
                                fill.taker_order_id,
                                &fill.maker_user_id,
                                &order.user_id,
                                price,
                                size,
                                &fill.taker_side,
                                batch_timestamp_ms,
                            )
                            .await;
                        } else {
                            warn!(
                                trade_id = fill.trade_id,
                                "validator pg replay: failed to parse fill price/size"
                            );
                        }
                    }
                }
            }
        }
    });

    // Background orchestration loop
    // Persist last_ledger to avoid re-processing deposits on restart
    let ledger_file = "/tmp/perp-9088/last_ledger.txt";
    let mut last_ledger: u32 = std::fs::read_to_string(ledger_file)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    if last_ledger > 0 {
        info!(last_ledger, "resumed from persisted ledger index");
        // #131 AC-R1/D-2 C-R2: seed the enclave's sealed replay watermark from the
        // persisted high-water (advance-only, sequencer-only — deposits are sequencer
        // work). Makes the watermark durable across a later /tmp loss and closes the
        // β8→β9 migration boundary where the enclave watermark loads as 0. Best-effort:
        // the enclave already holds the sealed value; a failed seed just skips this
        // belt-and-suspenders advance.
        if is_sequencer.load(Ordering::Relaxed) {
            match perp.set_deposit_watermark(last_ledger as u64).await {
                Ok(_) => info!(last_ledger, "seeded enclave deposit watermark (D-2 C-R2)"),
                Err(e) => warn!("deposit watermark seed skipped: {e}"),
            }
        }
    }
    let mut current_price: f64 = 0.0;

    let mut last_price_update = Instant::now() - Duration::from_secs(cli.price_interval + 1);
    let mut last_liquidation_scan =
        Instant::now() - Duration::from_secs(cli.liquidation_interval + 1);
    let mut last_funding_instant = Instant::now();
    let mut last_state_save = Instant::now();
    // #131 3d — Tier-1 reserves publisher (opt-in via RESERVES_PUBLISH; sequencer-only).
    let reserves_publisher_cfg = reserves_publisher::ReservesPublisherConfig::from_env();
    if reserves_publisher_cfg.is_some() {
        info!("reserves publisher ENABLED (Tier-1 single attested-enclave, sequencer-only)");
    }

    // #131 P3 — SPV-proven deposits. Opt-in via PERP_DEPOSIT_SPV=1: until an operator
    // has armed the boundary every submission refuses with -85, so a driver running by
    // default would fill the log with refusals on every upgraded node.
    //
    // The collector starts regardless of role and never stops. rippled serves no
    // validation history, so a signature missed while we were not listening is gone and
    // the deposit it would have proven becomes uncreditable — a follower that is
    // promoted later needs the buffer already warm, not started at promotion.
    //
    // The attested-clock driver consumes the SAME validation stream (trusted-price part
    // (2) step 3), so the collector is started when EITHER driver is on and the buffer is
    // shared. Two collectors on one rippled would double the subscription for no gain.
    let mut deposit_cfg = deposit_spv::DepositDriverConfig::from_env(&escrow_address);
    // In log mode the scan cursor and the unproven list default into the log store dir,
    // so every log node resumes where it stopped without extra configuration.
    if let (Some(d), Some(dir)) = (deposit_cfg.as_mut(), cli.log_store_dir.as_ref()) {
        if d.cursor_path.is_none() {
            d.cursor_path = Some(dir.join("deposit-scan.cursor"));
        }
        if d.unproven_path.is_none() {
            d.unproven_path = Some(dir.join("deposit-unproven.jsonl"));
        }
    }
    // F1 (REQ-e2e-deposit-auth-surface-gaps, auditor ruling 2026-10-15): when this node runs
    // SPV deposits, the per-node SPV scanner is the SOLE crediting path. The legacy credit
    // path in the tick loop stands down so exactly one path ever credits a deposit (no
    // double-credit); pre-arm the enclave refuses legacy with -85 anyway, post-arm the SPV
    // scanner credits. The enclave -85 remains the backstop.
    let spv_deposits_enabled = deposit_cfg.is_some();
    let clock_cfg = attested_clock::ClockDriverConfig::from_env();
    // GAP B withdrawal reconcile (consumer side). Shares the validations collector + buffer:
    // finalize / R-a need the validator signatures for the ledger a withdrawal landed in,
    // exactly as the deposit scanner does.
    let reconcile_cfg = if log_settle_pool.is_some() {
        withdrawal_reconcile::ReconcileLoopConfig::build(&escrow_address)
    } else {
        withdrawal_reconcile::ReconcileLoopConfig::from_env(&escrow_address)
    };
    // Escrow posture: every node proves the escrow's on-ledger spend authority to its OWN enclave,
    // which co-signs withdrawals only while that proof is recent and OK. Not sequencer-gated.
    match escrow_posture::PostureDriverConfig::from_env(&escrow_address) {
        Some(pcfg) => {
            tokio::spawn(escrow_posture::run_escrow_posture(pcfg, perp.clone()));
        }
        None => warn!(
            "escrow posture driver OFF (PERP_ESCROW_POSTURE=0): this node's enclave co-signs no withdrawal"
        ),
    }
    if deposit_cfg.is_some() || clock_cfg.is_some() || reconcile_cfg.is_some() {
        // The UNION of whatever both configs name, deduplicated. Either driver alone is
        // enough to want the collector, and if both are on they should not open the same
        // subscription twice.
        let mut ws_urls: Vec<String> = deposit_cfg
            .as_ref()
            .map(|d| d.ws_urls.clone())
            .unwrap_or_default();
        if let Some(c) = clock_cfg.as_ref() {
            for u in &c.ws_urls {
                if !ws_urls.contains(u) {
                    ws_urls.push(u.clone());
                }
            }
        }
        if let Some(r) = reconcile_cfg.as_ref() {
            let u = r.ws_url().to_string();
            if !ws_urls.contains(&u) {
                ws_urls.push(u);
            }
        }
        assert!(!ws_urls.is_empty(), "one of the configs is present");
        let buffer = validation_buffer.clone();
        info!(
            sources = ws_urls.len(),
            "validations collector: one per endpoint"
        );
        tokio::spawn(deposit_spv::run_validation_collectors(
            ws_urls,
            buffer.clone(),
        ));
        if let Some(dcfg) = deposit_cfg {
            let sink = match log_deposit_pool.clone() {
                Some(pool) => deposit_spv::DepositSink::Log(pool),
                None => deposit_spv::DepositSink::Enclave(perp.clone()),
            };
            let hist = match (&sink, dcfg.historical_proof_url.clone()) {
                (deposit_spv::DepositSink::Log(_), Some(proof_url)) => {
                    Some(deposit_spv::HistoricalCtx {
                        proof_url,
                        quorum: dcfg.historical_quorum,
                        enclave: log_client::LogClient::new(&cli.enclave_url)?,
                    })
                }
                _ => None,
            };
            info!(
                cursor = ?dcfg.cursor_path,
                historical = hist.is_some(),
                "deposit-spv: scan cursor and historical proofs"
            );
            tokio::spawn(deposit_spv::run_deposit_scanner(
                dcfg,
                sink,
                buffer.clone(),
                hist,
            ));
            info!("deposit-spv ENABLED — scanner PER-NODE (each node SPV-verifies + credits its own enclave; E 2026-10-14)");
        }
        let log_sweep = match (reconcile_cfg, log_settle_pool.clone()) {
            (Some(rcfg), Some(pool)) => {
                // #225 E6: under the log the settle ecalls are refused; the sweep pools proofs instead
                tokio::spawn(withdrawal_reconcile::run_withdrawal_reconcile_log(
                    rcfg,
                    perp.clone(),
                    pool,
                    buffer.clone(),
                    log_client::LogClient::new(&cli.enclave_url)?,
                    log_health.clone(),
                ));
                info!("log withdrawal sweep ENABLED — E6 settle proofs pooled for the leader (every member)");
                None
            }
            (rcfg, _) => rcfg,
        };
        if let (Some(rcfg), Some(journal)) = (log_sweep, withdrawal_journal.clone()) {
            tokio::spawn(withdrawal_reconcile::run_withdrawal_reconcile(
                rcfg,
                perp.clone(),
                journal,
                buffer.clone(),
            ));
            info!(
                "withdrawal-reconcile ENABLED — reserve->finalize/rollback driver + boot sweep (per-node)"
            );
        }
        // Follower reserve: deliver every withdrawal to every signer, strictly in Sequence
        // order per signer, so each enclave reserves (and later settles) it.
        if let (Some(journal), Some(signers), Some(stx)) = (
            withdrawal_journal.clone(),
            app_state.signers_config.clone(),
            app_state.signing_tx.clone(),
        ) {
            tokio::spawn(withdrawal::run_delivery_loop(signers, stx, journal, 10));
            info!("withdrawal delivery ENABLED — every signer receives every withdrawal, in order");
        }
        // THE ONE WAY THE STALE-PIN BRICK RETURNS (audit 2026-10-06). The clock is
        // OFF-by-default and unl-refresh is ON-by-default, so the dangerous configuration is
        // narrow and specific: someone sets PERP_UNL_REFRESH=0 and arms the clock. Then the
        // enclave's derived validator set ages with nothing refreshing it, one stale signing
        // key is the whole 5-of-6 margin, and the clock refuses every ledger — which is
        // exactly what happened the last time it was switched on. Refusing that pair costs
        // nothing legitimate: there is no reason to want attested time while deliberately
        // freezing the trust root it is checked against.
        let unl_off = std::env::var("PERP_UNL_REFRESH").ok().as_deref() == Some("0");
        if attested_clock::clock_must_refuse(clock_cfg.is_some(), unl_off) {
            error!(
                metric = "attested_clock_refused_unl_off",
                "attested-clock NOT started: PERP_ATTESTED_CLOCK is on while PERP_UNL_REFRESH=0. \
                 The clock is checked against the enclave's derived validator set, and with \
                 nothing refreshing that set one rotated signing key is the whole 5-of-6 \
                 margin — the clock would then refuse every ledger. Remove PERP_UNL_REFRESH=0 \
                 or leave the clock off."
            );
        } else if let Some(ccfg) = clock_cfg {
            // Deliberately NOT sequencer-gated: each node advances its own clock from a
            // header it verified itself. A cluster cosign would buy nothing here and
            // would cost liveness on the path whose stalling halts trading.
            tokio::spawn(attested_clock::run_attested_clock(
                ccfg,
                perp.clone(),
                buffer,
                clock_health.clone(),
            ));
            info!("attested-clock ENABLED (every node, not only the sequencer)");
        }
    }

    // The trust root under BOTH of the above: the enclave derives each validator's signing
    // key from a manifest, and a validator that rotates its key leaves a stale entry. With
    // 6 anchored masters and an >=80% floor the quorum is 5-of-6 — ONE stale entry is the
    // whole margin. Permissionless in the enclave, so this needs no ceremony; it needs a
    // caller, which it has never had.
    if let Some(ucfg) = unl_refresh::UnlRefreshConfig::from_env() {
        tokio::spawn(unl_refresh::run_unl_refresh(
            ucfg,
            perp.clone(),
            unl_health.clone(),
        ));
        info!("unl-refresh ENABLED (validator manifests kept current)");
    } else {
        warn!(
            metric = "unl_refresh_disabled",
            "unl-refresh is DISABLED (PERP_UNL_REFRESH=0): the enclave's derived validator \
             set will age with nothing refreshing it, and SPV deposits already depend on \
             it. One stale signing key is the whole 5-of-6 margin."
        );
    }
    let mut last_reserves_commit = Instant::now();

    // Which price path the enclave is running. Asked once and cached: it can only change
    // across an enclave rebuild, and asking every tick would be noise.
    let mut live_price_path: Option<price_feed::LivePricePath> = None;
    let price_interval = Duration::from_secs(cli.price_interval);
    let liquidation_interval = Duration::from_secs(cli.liquidation_interval);

    info!(escrow = %escrow_address, "orchestrator started");

    // Market Making Vault — singleton (only runs on sequencer)
    let _vault_mm_singleton = if cli.vault_mm {
        let vault_config = vault_mm::VaultMmConfig {
            half_spread: cli.vault_mm_spread,
            order_size: cli.vault_mm_size.clone(),
            levels: cli.vault_mm_levels,
            strategy: vault_mm::VaultStrategy::MarketMaking,
            max_inventory: cli.vault_mm_max_inventory,
            ..Default::default()
        };
        vault_mm::seed_vault_deposit(&perp, &vault_config).await;
        let vault_state = app_state.clone();
        Some(singleton::spawn("vault-mm", role_rx_vault_mm, move || {
            let state = vault_state.clone();
            let cfg = vault_config.clone();
            async move { vault_mm::run_vault_mm(state, cfg).await }
        }))
    } else {
        None
    };

    // Delta Neutral Vault — singleton (only runs on sequencer)
    let _vault_dn_singleton = if cli.vault_dn {
        let vault_config = vault_mm::VaultMmConfig {
            user_id: "vault:dn".into(),
            half_spread: cli.vault_mm_spread,
            order_size: cli.vault_mm_size.clone(),
            levels: cli.vault_mm_levels,
            strategy: vault_mm::VaultStrategy::DeltaNeutral,
            max_delta: 500.0,
            max_inventory: cli.vault_mm_max_inventory,
            ..Default::default()
        };
        vault_mm::seed_vault_deposit(&perp, &vault_config).await;
        let vault_state = app_state.clone();
        Some(singleton::spawn("vault-dn", role_rx_vault_dn, move || {
            let state = vault_state.clone();
            let cfg = vault_config.clone();
            async move { vault_mm::run_vault_mm(state, cfg).await }
        }))
    } else {
        None
    };

    let mut tick = tokio::time::interval(Duration::from_secs(1));

    loop {
        tick.tick().await;

        // Loaded ONCE per tick: the role watcher runs in another task and can flip
        // this between statements, so read it to a local and use that local for both
        // the price-tick decision below and the sequencer gate, rather than loading
        // twice and racing within a single iteration.
        let is_seq = is_sequencer.load(Ordering::Relaxed);

        // ── Price tick — shared by ALL nodes ─────────────────────────────────
        // Fetch the price and derive the live price path at most ONCE per interval,
        // BEFORE the sequencer gate, so validators reach the per-node signed push.
        // The timer advances here, so neither the per-node signed push (all nodes)
        // nor the sequencer-only operator-feed push below can double-fetch or
        // double-advance it. `priced_this_tick` carries the single fetched price
        // into the sequencer-only section; `None` means no fetch happened this tick.
        let mut priced_this_tick: Option<f64> = None;
        if last_price_update.elapsed() >= price_interval {
            // DERIVE which price path is live; do not carry our own copy of the
            // switch. Publishers are anchored by a RECOMPILE of the enclave, and
            // that same constant turns ecall_perp_update_price into a -94 refusal
            // — so a config flag here would have to agree with a constant we
            // cannot see, and the two would eventually disagree. Ask instead.
            //
            // Cached because it only changes across an enclave rebuild, and a
            // status call on every price tick would be pure noise. Unknown means
            // "we have not been told yet", not "operator feed": pushing the raw
            // feed at an enclave that has moved on is how the mark goes stale
            // while every call still returns a tidy error.
            if live_price_path.is_none() {
                match perp.price_publisher_status().await {
                    Ok(v) => match price_feed::live_price_path(&v) {
                        Ok(p) => {
                            info!(path = ?p, "price path derived from the enclave");
                            live_price_path = Some(p);
                        }
                        Err(e) => warn!("publisher status unreadable: {e}"),
                    },
                    // An older enclave has no such route. That is not an error: it
                    // predates the signed track entirely, so the operator feed IS
                    // the path, and saying so once beats asking forever.
                    Err(e) => {
                        info!(
                            "no publisher-status route ({e}) — treating this \
                             enclave as operator-fed"
                        );
                        live_price_path = Some(price_feed::LivePricePath::OperatorFeed);
                    }
                }
            }

            // Who needs a price this tick? The sequencer ALWAYS does (mark/ws, and
            // current_price feeds liquidation + funding). A validator needs one ONLY
            // on the signed-median path, to sign its per-node quote — in operator-feed
            // mode a validator fetches nothing, exactly as before this change.
            let want_price =
                is_seq || live_price_path == Some(price_feed::LivePricePath::SignedMedian);
            if want_price {
                match price_feed::fetch_xrp_price(&http_client).await {
                    Ok(price) => {
                        priced_this_tick = Some(price);
                        // PER-NODE signed-median push: runs on EVERY node (sequencer
                        // AND validators). The operator-feed push stays sequencer-only,
                        // in the gated section below.
                        if live_price_path == Some(price_feed::LivePricePath::SignedMedian) {
                            push_signed_median_quote(&perp, price).await;
                        }
                    }
                    Err(e) => warn!("price fetch failed: {:#}", e),
                }
            }
            last_price_update = Instant::now();
        }

        // Sequencer-only work: operator-feed price push, deposits, liquidations,
        // funding, reserves. Validators only replay batches from the sequencer.
        if !is_seq {
            // Validators still save their own sealed state periodically
            if last_state_save.elapsed() >= STATE_SAVE_INTERVAL {
                if let Err(e) = perp.save_state().await {
                    warn!("state save failed: {:#}", e);
                }
                last_state_save = Instant::now();
            }
            continue;
        }

        let now_ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // Operator-feed price push + local mark/ws — SEQUENCER-ONLY, reusing the one
        // price fetched above this tick (no second fetch, no second timer advance).
        if let Some(price) = priced_this_tick {
            current_price = price;
            let index_fp8 = float_to_fp8_string(price);
            // Mark price = orderbook mid if available, else index
            let mark = match app_state.engine.ticker().await {
                (_, _, Some(mid)) => mid.to_f64(),
                _ => price,
            };
            let mark_fp8 = float_to_fp8_string(mark);
            match live_price_path {
                Some(price_feed::LivePricePath::OperatorFeed) => {
                    if let Err(e) = perp.update_price(&mark_fp8, &index_fp8, now_ts).await {
                        error!("price update failed: {:#}", e);
                    }
                }
                Some(price_feed::LivePricePath::SignedMedian) => {
                    // Publishers are anchored: the operator feed is no longer allowed
                    // to set the mark, and pretending otherwise would earn -94 every
                    // tick. The signed quotes were already pushed per-node above; there
                    // is nothing for this sequencer-only block to push.
                    tracing::debug!("signed-median path is live; not pushing the operator feed");
                }
                None => {}
            }
            app_state
                .mark_price
                .store(crate::types::FP8::from_f64(mark).raw(), Ordering::Relaxed);
            let _ = app_state.ws_tx.send(WsEvent::Ticker {
                mark_price: mark_fp8,
                index_price: index_fp8,
                timestamp: now_ts,
            });
        }

        // Deposit scanning
        match monitor.scan_deposits(last_ledger).await {
            Ok((deposits, new_ledger)) => {
                for deposit in &deposits {
                    if spv_deposits_enabled {
                        // F1: SPV scanner owns crediting on this node; legacy path stands
                        // down (exactly one crediting path; enclave -85 is the backstop).
                        continue;
                    }
                    // REQ-20-impl R2: thread destination_tag through to
                    // perp.deposit. Enclave routes the credit per the
                    // bindings map (REQ-20 §4.2): bound → bound user;
                    // unbound tag → __unclaimed__; no tag → sender_addr.
                    // Native XRP only (the scanner never yields anything else) → xrp_balance.
                    let credit_result = perp
                        .deposit_xrp(
                            &deposit.sender,
                            &deposit.amount,
                            &deposit.tx_hash,
                            deposit.destination_tag,
                            deposit.ledger_index,
                        )
                        .await;
                    if let Err(e) = credit_result {
                        error!(sender = %deposit.sender, "deposit credit failed: {:#}", e);
                    } else {
                        if let Some(db) = &app_state.db {
                            db.insert_deposit(
                                &deposit.sender,
                                &deposit.amount,
                                &deposit.tx_hash,
                                new_ledger,
                            )
                            .await;
                        }
                        let _ = events_pub_tx.try_send(p2p::StateEvent::Deposit {
                            user_id: deposit.sender.clone(),
                            amount: deposit.amount.clone(),
                            tx_hash: deposit.tx_hash.clone(),
                            ledger_index: new_ledger,
                        });
                    }
                }
                if new_ledger > last_ledger {
                    last_ledger = new_ledger;
                    let _ = std::fs::write(ledger_file, last_ledger.to_string());
                }
            }
            Err(e) => warn!("deposit scan failed: {:#}", e),
        }

        // Liquidation scanning
        if last_liquidation_scan.elapsed() >= liquidation_interval && current_price > 0.0 {
            run_liquidation_scan(
                &perp,
                current_price,
                &app_state.ws_tx,
                &app_state.db,
                &events_pub_tx,
            )
            .await;
            last_liquidation_scan = Instant::now();
        }

        // Funding (F-3): a trigger. The enclave decides whether an interval is due and the rate
        // (VWAP of its accepted fills vs the signed index, clamped); nothing here computes one.
        if last_funding_instant.elapsed() >= FUNDING_TRIGGER_EVERY {
            match perp.apply_funding().await {
                Ok(resp) if resp["status"].as_str() == Some("armed") => {
                    info!("funding clock armed by the enclave (first trigger on this state; nothing applied)");
                }
                Ok(resp) => {
                    let rate_raw = resp["funding_rate"]
                        .as_str()
                        .and_then(|s| s.parse::<crate::types::FP8>().ok())
                        .map(|fp| fp.raw())
                        .unwrap_or(0);
                    let (mark_raw, index_raw) = match perp.price_status().await {
                        Ok(st) => (
                            st["mark_price"]
                                .as_str()
                                .and_then(|s| s.parse::<crate::types::FP8>().ok())
                                .map(|f| f.raw())
                                .unwrap_or(0),
                            st["index_price"]
                                .as_str()
                                .and_then(|s| s.parse::<crate::types::FP8>().ok())
                                .map(|f| f.raw())
                                .unwrap_or(0),
                        ),
                        Err(_) => (app_state.mark_price.load(Ordering::Relaxed), 0),
                    };
                    info!(rate = rate_raw, "funding applied by the enclave");
                    app_state.funding_rate.store(rate_raw, Ordering::Relaxed);
                    app_state.last_funding_time.store(now_ts, Ordering::Relaxed);
                    let mut funding_payments = Vec::new();
                    if let Some(payments) = resp.get("payments").and_then(|v| v.as_array()) {
                        for p in payments {
                            let user_id = p["user_id"].as_str().unwrap_or("");
                            let pos_id = p["position_id"].as_i64().unwrap_or(0);
                            let side = p["side"].as_str().unwrap_or("");
                            let payment = p["payment"]
                                .as_str()
                                .and_then(|s| s.parse::<crate::types::FP8>().ok())
                                .map(|fp| fp.raw())
                                .unwrap_or(0);
                            if let Some(db) = &app_state.db {
                                db.insert_funding_payment(
                                    user_id, pos_id, side, payment, rate_raw, mark_raw, now_ts,
                                )
                                .await;
                            }
                            funding_payments.push(p2p::FundingPayment {
                                user_id: user_id.to_string(),
                                position_id: pos_id,
                                side: side.to_string(),
                                payment,
                            });
                        }
                        info!(count = payments.len(), "persisted funding payments");
                    }
                    if let Some(db) = &app_state.db {
                        db.insert_funding_event(rate_raw, mark_raw, index_raw, now_ts)
                            .await;
                    }
                    let _ = events_pub_tx.try_send(p2p::StateEvent::Funding {
                        rate_raw,
                        mark_raw,
                        index_raw,
                        timestamp: now_ts,
                        payments: funding_payments,
                        interval_start: resp["interval_start"].as_u64().unwrap_or(0),
                    });
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    if msg.contains("rc=-121") {
                        tracing::debug!("funding not due yet (enclave)");
                    } else {
                        warn!("funding trigger refused: {msg}");
                    }
                }
            }
            last_funding_instant = Instant::now();
        }

        // #131 3d — Tier-1 reserves commit (sequencer-only region; opt-in). The
        // sequencer enclave computes + signs the liabilities root; this only relays
        // the owner signature to the Safe and pays gas (AC-R2-1).
        if let Some(rcfg) = reserves_publisher_cfg.as_ref() {
            if last_reserves_commit.elapsed() >= Duration::from_secs(rcfg.interval_secs) {
                match signers_config
                    .as_ref()
                    .and_then(|c| c.local_signer.as_ref())
                {
                    Some(signer) => {
                        match reserves_publisher::run_reserves_commit_once(
                            rcfg,
                            &perp,
                            &signer.address,
                            &signer.session_key,
                            &operator_capital_account_ids,
                            Some(&reserves_figures_cache),
                        )
                        .await
                        {
                            Ok(tx) => info!(tx = %tx, "reserves-commit published to Base-Sepolia"),
                            // `{:#}` NOT `{}`. On an anyhow::Error, `{}` prints only the
                            // OUTERMOST context — which here was a hand-written guess at the
                            // cause — and discards the source chain where the enclave's own
                            // rc lives (PerpClient::post deliberately keeps the body for
                            // exactly this reason). The cluster logged that guess hourly for
                            // over a week, 166 times, so nobody could tell which refusal it
                            // was. Same defect as the clock refusal fixed in #91.
                            Err(e) => {
                                // And now CLASSIFY it, because a code is not an instruction.
                                // The measured history: 197 refusals with -40 (custody below
                                // liabilities), then 381 with -96 (the Base owner-set
                                // projection out of sync) — two different operator actions
                                // behind one unchanging sentence for seventeen days.
                                let msg = format!("{e:#}");
                                match reserves_publisher::classify_commit_from_error(&msg) {
                                    Some(r) => warn!(
                                        refusal = ?r,
                                        transient = reserves_publisher::commit_is_transient(&r),
                                        action = reserves_publisher::commit_action(&r),
                                        "reserves-commit refused: {msg}"
                                    ),
                                    // No rc in the chain. SAY SO rather than classify a guess
                                    // — a guess is exactly what this line used to be.
                                    None => {
                                        warn!("reserves-commit refused, NO rc in the chain: {msg}")
                                    }
                                }
                            }
                        }
                    }
                    None => warn!("reserves-commit enabled but no local_signer in signers_config"),
                }
                last_reserves_commit = Instant::now();
            }
        }

        // State save (every 5 minutes)
        if last_state_save.elapsed() >= STATE_SAVE_INTERVAL {
            if let Err(e) = perp.save_state().await {
                warn!("state save failed: {:#}", e);
            }
            last_state_save = Instant::now();
        }
    }
}

/// XRPL testnet network id for signed price quotes.
///
/// = xrpl_anchor_network_id() = FNV-1a over the 6 baked anchored validator masters
/// (enclave xrpl_anchored_validators.h); recompute if the validator anchor changes;
/// a mismatch makes the enclave reject the quote with -93.
const NETWORK_ID_TESTNET: u32 = 959_427_577;

/// Market id for the signed price push. The enclave accepts any market_id and routes
/// it; we sign and POST with the same value.
const SIGNED_PRICE_MARKET_ID: u32 = 0;

/// Per-node signed-median price push — the signed path's "own path".
///
/// Runs on EVERY node (sequencer AND validators) when the live price path is
/// SignedMedian. It does NOT fetch a price of its own — the caller passes the one
/// price already fetched this tick — then signs a quote bundle and POSTs it to the
/// LOCAL enclave's median consumer (`update_price_signed`).
///
/// MECHANISM-PROOF ONLY: the N quotes are all signed by THIS node from the test keys
/// in `PRICE_PUBLISHER_KEYS`. In production each quote comes from an INDEPENDENT
/// publisher service; one node signing all N is a 1-of-1 costume that proves the
/// enclave's verify+median+threshold mechanism, not publisher independence.
/// This node's wall clock in ripple-epoch seconds (0 if the clock is before 2000: the callers then see
/// every attested time as fresh-or-future and every order as live, never a wrapped value).
fn wall_ripple_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
        .saturating_sub(price_publisher::RIPPLE_EPOCH_OFFSET_SECS)
}

async fn push_signed_median_quote(perp: &PerpClient, price: f64) {
    // No key file configured => do nothing (a key is NEVER hardcoded). A node that
    // should drive the signed feed sets PRICE_PUBLISHER_KEYS to its test-key JSON.
    let keys_path = match std::env::var("PRICE_PUBLISHER_KEYS") {
        Ok(p) if !p.is_empty() => p,
        _ => {
            warn!(
                "signed-median path is live but PRICE_PUBLISHER_KEYS is unset; skipping the \
                 per-node signed push (no key is ever hardcoded)"
            );
            return;
        }
    };

    // price_fp8 = round(price * 1e8) via the crate's ONE float->fp8 conversion.
    let price_fp8 = crate::types::FP8::from_f64(price).raw();

    // publish_time: ripple-epoch seconds = unix_secs - 946_684_800. Subtract with
    // saturating_sub, never a wrapping `-`: a clock before the ripple epoch (2000)
    // is nonsense, and 0 lets the enclave reject it rather than us wrapping below
    // zero. unix secs come from SystemTime as a u64, no cast.
    let unix_now = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_secs(),
        Err(_) => {
            warn!("system clock is before the unix epoch; skipping the signed push");
            return;
        }
    };
    let publish_time = unix_now.saturating_sub(price_publisher::RIPPLE_EPOCH_OFFSET_SECS);

    let blob = match price_publisher::test_sign_local_quotes(
        &keys_path,
        NETWORK_ID_TESTNET,
        SIGNED_PRICE_MARKET_ID,
        price_fp8,
        publish_time,
    ) {
        Ok(b) => b,
        Err(e) => {
            warn!("signed-median quote signing failed: {:#}", e);
            return;
        }
    };

    match perp
        .update_price_signed(&blob, SIGNED_PRICE_MARKET_ID)
        .await
    {
        // The enclave accepted the bundle and recomputed the median mark.
        Ok(_) => {
            info!(
                price_fp8,
                publish_time, "signed-median price accepted by the local enclave"
            )
        }
        // Classify the common refusals so the log says WHICH gate rejected it:
        //   -93  network/market id or a signature mismatch
        //   -92  no attested clock yet (the signed path needs the clock running)
        //    -7  NOT_ENOUGH distinct valid quotes to meet the threshold
        Err(e) => warn!("signed-median push refused by the local enclave: {:#}", e),
    }
}

/// §10.5 corpus, ceremony half. Parses the signer triples, seals the founding epoch, admits NEW's
/// measurement onto OLD's allowlist, and runs the real ceremony. Every step refuses a non-loopback
/// base before it contacts anything.
#[allow(clippy::too_many_arguments)]
async fn cli_upgrade_corpus_ceremony(
    old_url: &str,
    new_url: &str,
    mrenclave_new_hex: &str,
    escrow_hex: &str,
    signer_specs: &[String],
    skip_genesis: bool,
    stop_after_genesis: bool,
    genesis_gov_key: Option<PathBuf>,
) -> anyhow::Result<()> {
    use anyhow::{bail, Context};
    use upgrade_corpus::CorpusSigner;

    upgrade_corpus::check_loopback(old_url)?;
    upgrade_corpus::check_loopback(new_url)?;

    // The floor is structural, not a preference: adding anything to the governed allowlist needs
    // TRUSTED_MRENCLAVES_REPRO_MIN = 2 DISTINCT reproducers, and a one-signer list can never
    // satisfy it. Refused here with the reason rather than as an opaque enclave error later.
    if signer_specs.len() < 2 {
        bail!(
            "at least two --signer are required: the allowlist's reproducibility floor is 2 \
             DISTINCT signers, so a one-signer SignerList cannot admit NEW's measurement at all"
        );
    }

    let mut signers = Vec::new();
    for spec in signer_specs {
        // splitn(4) and not split(): the fourth field is a URL and keeps its own colons.
        let parts: Vec<&str> = spec.splitn(4, ':').collect();
        if parts.len() != 4 {
            bail!(
                "--signer wants address:session_key_hex:compressed_pubkey_hex:node_base_url, got \
                 {spec:?}. The node base is required because each enclave can only sign for keys \
                 IT holds, and the founding set has one account per node."
            );
        }
        upgrade_corpus::check_loopback(parts[3])?;
        signers.push(CorpusSigner {
            address: parts[0].to_string(),
            session_key_hex: parts[1].to_string(),
            compressed_pubkey: hex::decode(parts[2])
                .with_context(|| format!("signer {} pubkey not hex", parts[0]))?,
            base: parts[3].to_string(),
        });
    }

    let escrow_raw = hex::decode(escrow_hex.trim_start_matches("0x")).context("escrow not hex")?;
    if escrow_raw.len() != 20 {
        bail!("escrow is {} bytes, expected 20", escrow_raw.len());
    }
    let mut escrow = [0u8; 20];
    escrow.copy_from_slice(&escrow_raw);

    let mre_raw = hex::decode(mrenclave_new_hex).context("mrenclave_new not hex")?;
    if mre_raw.len() != 32 {
        bail!("mrenclave_new is {} bytes, expected 32", mre_raw.len());
    }
    let mut mrenclave_new = [0u8; 32];
    mrenclave_new.copy_from_slice(&mre_raw);

    if skip_genesis {
        println!("corpus: genesis SKIPPED on request");
    } else {
        upgrade_corpus::corpus_genesis(
            escrow,
            &signers,
            signers.len() as u32,
            old_url,
            new_url,
            genesis_gov_key.clone(),
        )
        .await?;
        println!("corpus: founding epoch sealed on both nodes");
    }

    if stop_after_genesis {
        println!(
            "corpus: stopping after genesis — RESTART both nodes before the next phase, or the \
             export refuses with NOT_BOOTSTRAPPED (-23): only the startup load populates the \
             enclave's SignerList cache"
        );
        return Ok(());
    }

    upgrade_corpus::corpus_admit_new_on_old(
        old_url,
        &signers,
        escrow,
        &mrenclave_new,
        genesis_gov_key.as_deref(),
    )
    .await?;
    println!("corpus: NEW's measurement admitted onto OLD's allowlist");

    let nonce = upgrade_corpus::corpus_ceremony(
        old_url,
        new_url,
        mrenclave_new_hex,
        &signers,
        escrow,
        genesis_gov_key.as_deref(),
    )
    .await?;
    println!("corpus: ceremony COMPLETE, nonce={nonce}");
    Ok(())
}

#[cfg(test)]
mod replica_tests {
    use super::*;

    #[test]
    fn replica_refusals_retry_only_when_not_yet_applicable() {
        // funding: not due on our clock / our mark stale -> retry; anything else -> divergence alarm
        assert_eq!(
            classify_replica_refusal("funding replica refused (rc=-121)", false),
            ReplicaRefusal::Retry
        );
        assert_eq!(
            classify_replica_refusal("funding replica refused (rc=-95)", false),
            ReplicaRefusal::Retry
        );
        for rc in ["-122", "-123", "-124", "-14", "-17"] {
            assert_eq!(
                classify_replica_refusal(&format!("funding replica refused (rc={rc})"), false),
                ReplicaRefusal::Divergence,
                "funding rc={rc}"
            );
        }
        // liquidation: only a stale mark retries; "healthy at our mark" (-6) is a divergence alarm
        assert_eq!(
            classify_replica_refusal("Liquidation refused (rc=-95)", true),
            ReplicaRefusal::Retry
        );
        assert_eq!(
            classify_replica_refusal("Liquidation refused (rc=-6)", true),
            ReplicaRefusal::Divergence
        );
        assert_eq!(
            classify_replica_refusal("Liquidation refused (rc=-121)", true),
            ReplicaRefusal::Divergence
        );
    }

    #[test]
    fn funding_event_from_an_older_leader_still_decodes() {
        let old = r#"{"type":"funding","rate_raw":5,"mark_raw":1,"index_raw":1,"timestamp":9,"payments":[]}"#;
        let ev: p2p::StateEvent = serde_json::from_str(old).expect("older leader's event decodes");
        match ev {
            p2p::StateEvent::Funding { interval_start, .. } => {
                assert_eq!(interval_start, 0, "absent -> 0 = nothing to replicate")
            }
            _ => panic!("wrong variant"),
        }
    }
}

#[cfg(test)]
mod database_url_env_tests {
    use super::*;
    use clap::CommandFactory;

    /// The database URL carries a password. It must be settable from the environment (so it never
    /// has to appear in argv, which every local user can read), and clap must never echo its value
    /// (in --help or an error message).
    #[test]
    fn the_database_url_comes_from_the_environment_and_is_never_echoed() {
        let cmd = Cli::command();
        let arg = cmd
            .get_arguments()
            .find(|a| a.get_id() == "database_url")
            .expect("--database-url exists");
        assert_eq!(
            arg.get_env().and_then(|e| e.to_str()),
            Some("PERP_DATABASE_URL")
        );
        assert!(
            arg.is_hide_env_values_set(),
            "the env value must not be shown in --help"
        );
        let help = cmd.clone().render_long_help().to_string();
        assert!(help.contains("PERP_DATABASE_URL"));
    }

    #[test]
    fn an_explicit_flag_still_reaches_run_args() {
        let flag = Cli::try_parse_from([
            "perp-dex-orchestrator",
            "--database-url",
            "postgres://u@localhost/db",
        ])
        .expect("parses");
        assert_eq!(
            flag.run.database_url.as_deref(),
            Some("postgres://u@localhost/db")
        );
    }
}
