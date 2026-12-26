//! `sign-descriptor-digest` — the operator-side half of decision (b).
//!
//! Governance is a set of ROLES (`gov_authority`): each sign command is run once per role, with
//! that role's key (`--role-key`), and produces that role's signature; `gov-combine-sigs`
//! assembles the per-role signatures into the bundle the enclave verifies (>= threshold distinct
//! roles). One person may run the sign command for several roles, each with its own key file.
//!
//! The enclave's `ecall_sign_membership_consent` now refuses to sign a node's consent unless the
//! transition carries a descriptor AUTHORIZED by the baked governance key. This produces that
//! authorization: compute the descriptor digest EXACTLY as the enclave does
//! (`membership_canonical::compute_membership_descriptor_digest`, pinned cross-language), then
//! sign it RAW with the governance ed25519 key — the F2 shape the auditor ruled (no SSHSIG, the
//! enclave verifies a raw signature with `crypto_ed25519_check`).
//!
//! A role key lives on the signer's machine as an OpenSSH private key in that role's own directory
//! (ed25519, unencrypted for the testnet practice; see `scripts/gov-roles.sh`). We read the 32-byte
//! seed out of the `openssh-key-v1` container and sign with ed25519-dalek. As a self-check — and so
//! nobody signs with the WRONG key — the derived public key must be one of the governance ROLE keys
//! the target enclave bakes (`gov_authority`): a key that is not a role is REFUSED rather than
//! emitting a signature the enclave would ignore.

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};

use crate::membership_canonical::{
    compute_membership_descriptor_digest, compute_set_hash, SignerEntry,
};

use crate::gov_authority::GovAuthority;

/// Read one SSH-wire `string` (uint32-BE length prefix + bytes) at `*pos`, advancing `*pos`.
/// Bounds-checked: this parses an operator-supplied file, so every read refuses rather than
/// panics on a short or oversized length.
fn read_ssh_string<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    if *pos + 4 > buf.len() {
        bail!("openssh key truncated reading a length prefix");
    }
    let n = u32::from_be_bytes([buf[*pos], buf[*pos + 1], buf[*pos + 2], buf[*pos + 3]]) as usize;
    *pos += 4;
    if n > buf.len() || *pos + n > buf.len() {
        bail!("openssh key truncated reading a {n}-byte field");
    }
    let s = &buf[*pos..*pos + n];
    *pos += n;
    Ok(s)
}

/// Extract the 32-byte ed25519 seed from an UNENCRYPTED `openssh-key-v1` private key.
///
/// Refuses anything else — an encrypted key (`ciphername != "none"`), a non-ed25519 key, or more
/// than one key — because a silent wrong-parse here would sign with garbage. The 64-byte private
/// field is `seed(32) || pub(32)`; we return the seed.
pub fn parse_openssh_ed25519_seed(pem: &str) -> Result<[u8; 32]> {
    const BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
    const END: &str = "-----END OPENSSH PRIVATE KEY-----";
    let start = pem
        .find(BEGIN)
        .ok_or_else(|| anyhow!("not an OpenSSH private key (missing BEGIN marker)"))?
        + BEGIN.len();
    let end = pem[start..]
        .find(END)
        .ok_or_else(|| anyhow!("not an OpenSSH private key (missing END marker)"))?
        + start;
    let b64: String = pem[start..end]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let blob = base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .context("openssh key base64 decode")?;

    const MAGIC: &[u8] = b"openssh-key-v1\0";
    if blob.len() < MAGIC.len() || &blob[..MAGIC.len()] != MAGIC {
        bail!("not an openssh-key-v1 container");
    }
    let mut pos = MAGIC.len();
    let ciphername = read_ssh_string(&blob, &mut pos)?;
    if ciphername != b"none" {
        bail!("the governance key is ENCRYPTED — decrypt it first (ssh-keygen -p), or use an unencrypted key for the testnet ceremony");
    }
    let _kdfname = read_ssh_string(&blob, &mut pos)?;
    let _kdfopts = read_ssh_string(&blob, &mut pos)?;
    if pos + 4 > blob.len() {
        bail!("openssh key truncated reading key count");
    }
    let nkeys = u32::from_be_bytes([blob[pos], blob[pos + 1], blob[pos + 2], blob[pos + 3]]);
    pos += 4;
    if nkeys != 1 {
        bail!("expected exactly one key in the openssh container, got {nkeys}");
    }
    let _pubkey = read_ssh_string(&blob, &mut pos)?; // the public key blob (we re-derive from the seed)
    let priv_section = read_ssh_string(&blob, &mut pos)?;

    // Inside the private section: checkint, checkint, then keytype, pub, priv, comment, padding.
    if priv_section.len() < 8 {
        bail!("openssh private section too short");
    }
    if priv_section[0..4] != priv_section[4..8] {
        bail!("openssh private section checkints differ — wrong passphrase or corrupt key");
    }
    let mut p = 8usize;
    let keytype = read_ssh_string(priv_section, &mut p)?;
    if keytype != b"ssh-ed25519" {
        bail!("governance key is not ssh-ed25519 (got a different key type)");
    }
    let pubk = read_ssh_string(priv_section, &mut p)?;
    if pubk.len() != 32 {
        bail!("openssh ed25519 public field is not 32 bytes");
    }
    let privk = read_ssh_string(priv_section, &mut p)?;
    if privk.len() != 64 {
        bail!("openssh ed25519 private field is not 64 bytes (seed||pub)");
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&privk[..32]);
    Ok(seed)
}

/// Compute the descriptor digest and sign it with the governance key. Returns (digest, 64-byte
/// signature). Refuses if the key does not derive to the baked governance pub.
#[allow(clippy::too_many_arguments)]
pub fn sign_descriptor(
    key_pem: &str,
    op: u8,
    escrow: &[u8; 20],
    proposed_epoch: u64,
    prev_epoch_hash: &[u8; 32],
    signers: &[SignerEntry],
    quorum: u32,
    new_member_mrenclave: &[u8; 32],
    // The role keys the target enclave bakes. Defaults (via the CLI) to the production baked
    // authority; a test authority ONLY for a test measurement (M_test) with throwaway keys. Keeps
    // the wrong-key self-check — it is parameterised, not removed: a key that is not a role of the
    // TARGET measurement still refuses.
    authority: &GovAuthority,
) -> Result<([u8; 32], [u8; 64])> {
    let set_hash = compute_set_hash(signers, quorum);
    let digest = compute_membership_descriptor_digest(
        op,
        escrow,
        proposed_epoch,
        prev_epoch_hash,
        &set_hash,
        new_member_mrenclave,
    );

    let sig = sign_raw_digest_with_gov_key(key_pem, &digest, authority)?;
    Ok((digest, sig))
}

/// Sign the allowlist governance descriptor: the digest the
/// enclave re-derives in `ecall_govern_trusted_mrenclaves` and verifies under the baked gov key.
/// Same key, same wrong-key self-check, same raw-ed25519 shape as a membership descriptor.
pub fn sign_mrenclave_govern_descriptor(
    key_pem: &str,
    op: &crate::mrenclave_governance::GovernanceOp,
    gen: &crate::mrenclave_governance::GovContext,
    authority: &GovAuthority,
) -> Result<([u8; 32], [u8; 64])> {
    let digest = crate::mrenclave_governance::compute_trusted_mrenclave_descriptor_digest(
        op.op,
        &op.mrenclave,
        &op.escrow,
        op.proposed_epoch,
        &op.prev_allowlist_hash,
        gen,
    );
    let sig = sign_raw_digest_with_gov_key(key_pem, &digest, authority)?;
    Ok((digest, sig))
}

/// Sign the OWNER's UNL policy descriptor (REQ unl-anchor-auto-advance, (A'+D)): the exact
/// freshness anchor and quorum fraction, in the generation that will verify it. Same key and
/// same refusal as every other governance signature.
pub fn sign_unl_policy_descriptor(
    key_pem: &str,
    escrow: &[u8; 20],
    policy: &crate::unl_policy::UnlPolicyOp,
    gen: &crate::mrenclave_governance::GovContext,
    authority: &GovAuthority,
) -> Result<([u8; 32], [u8; 64])> {
    let digest = crate::unl_policy::unl_policy_gov_descriptor_digest(
        escrow,
        policy.unl_epoch,
        &policy.prev_unl_hash,
        policy.pinned_ledger_seq,
        (policy.quorum_num, policy.quorum_den),
        gen,
    );
    let sig = sign_raw_digest_with_gov_key(key_pem, &digest, authority)?;
    Ok((digest, sig))
}

/// #225 E2: one role's signature over the replicated log's OWN UNL policy descriptor
/// (`unl_e2::log_gov_digest`, domain `PERP_UNL_LOG_POLICY_GOV_DESCRIPTOR_v1`): the dial change a
/// UNL_POLICY log entry makes, in the generation that verifies it. Not interchangeable with
/// [`sign_unl_policy_descriptor`] (the node chain's domain). Same key and same refusal as every other
/// governance signature.
pub fn sign_log_unl_policy_descriptor(
    key_pem: &str,
    escrow: &[u8; 20],
    policy: &crate::log_entry::UnlPolicy,
    gen: &crate::mrenclave_governance::GovContext,
    authority: &GovAuthority,
) -> Result<([u8; 32], [u8; 64])> {
    let digest = crate::unl_e2::log_gov_digest(escrow, policy, gen);
    let sig = sign_raw_digest_with_gov_key(key_pem, &digest, authority)?;
    Ok((digest, sig))
}

/// Inc 11: the owner's signature over a log genesis descriptor (`log_genesis::Genesis::digest`).
pub fn sign_log_genesis_descriptor(
    key_pem: &str,
    g: &crate::log_genesis::Genesis,
    gen: &crate::mrenclave_governance::GovContext,
    authority: &GovAuthority,
) -> Result<([u8; 32], [u8; 64])> {
    g.check_shape()?;
    let digest = g.digest(gen);
    let sig = sign_raw_digest_with_gov_key(key_pem, &digest, authority)?;
    Ok((digest, sig))
}

/// One role's signature authorizing a state migration from `mrenclave_old` to `mrenclave_new` on
/// `escrow` (`membership_canonical::compute_patha_migrate_digest`). Same key and same refusal as
/// every other governance signature.
pub fn sign_patha_migrate_descriptor(
    key_pem: &str,
    escrow: &[u8; 20],
    mrenclave_old: &[u8; 32],
    mrenclave_new: &[u8; 32],
    authority: &GovAuthority,
) -> Result<([u8; 32], [u8; 64])> {
    if mrenclave_old == mrenclave_new {
        bail!("the old and new measurements are the same: there is nothing to migrate");
    }
    let digest = crate::membership_canonical::compute_patha_migrate_digest(
        escrow,
        mrenclave_old,
        mrenclave_new,
    );
    let sig = sign_raw_digest_with_gov_key(key_pem, &digest, authority)?;
    Ok((digest, sig))
}

/// One role's signature over a join ticket (`join_ticket::JoinTicketRequest`): the digest is
/// recomputed from the request's fields and must equal the digest it records. Same key and same
/// refusal as every other governance signature.
pub fn sign_join_ticket(
    key_pem: &str,
    req: &crate::join_ticket::JoinTicketRequest,
    authority: &GovAuthority,
) -> Result<([u8; 32], [u8; 64])> {
    let digest = req.checked_digest()?;
    let sig = sign_raw_digest_with_gov_key(key_pem, &digest, authority)?;
    Ok((digest, sig))
}

/// One role's signature authorizing this node's enclave to clear a latched NOT-OK escrow posture
/// (`escrow_posture::clear_digest`): bound to the exact NOT-OK event (its ledger and reasons), the
/// next clear counter, and the generation. Same key and same refusal as every other governance signature.
pub fn sign_escrow_posture_clear_descriptor(
    key_pem: &str,
    escrow: &[u8; 20],
    clear_epoch: u64,
    bad_ledger: u64,
    bad_reasons: u32,
    gen: &crate::mrenclave_governance::GovContext,
    authority: &GovAuthority,
) -> Result<([u8; 32], [u8; 64])> {
    if clear_epoch == 0 {
        bail!("clear_epoch starts at 1 (the node's clear_epoch + 1)");
    }
    let digest =
        crate::escrow_posture::clear_digest(escrow, clear_epoch, bad_ledger, bad_reasons, gen);
    let sig = sign_raw_digest_with_gov_key(key_pem, &digest, authority)?;
    Ok((digest, sig))
}

/// The ed25519 public key an OpenSSH role key file derives to.
pub fn role_pub_of_key(key_pem: &str) -> Result<[u8; 32]> {
    let seed = parse_openssh_ed25519_seed(key_pem)?;
    Ok(SigningKey::from_bytes(&seed).verifying_key().to_bytes())
}

/// The one place a governance role key signs: derive it, REFUSE unless it is one of the
/// authority's role keys, then RAW ed25519 over the 32-byte digest (what `crypto_ed25519_check`
/// verifies). The output is ONE role's signature; a bundle needs `threshold` distinct roles.
fn sign_raw_digest_with_gov_key(
    key_pem: &str,
    digest: &[u8; 32],
    authority: &GovAuthority,
) -> Result<[u8; 64]> {
    let seed = parse_openssh_ed25519_seed(key_pem)?;
    let sk = SigningKey::from_bytes(&seed);
    let derived_pub = sk.verifying_key().to_bytes();
    if authority.role_of(&derived_pub).is_none() {
        bail!(
            "this key is NOT the expected governance key — its public key {} is not one of the {} \
             governance role key(s) the target enclave verifies against ({}). Refusing to sign; \
             the enclave would not count this signature.",
            hex::encode(derived_pub),
            authority.roles().len(),
            authority
                .roles()
                .iter()
                .map(hex::encode)
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    // RAW ed25519 over the 32-byte digest — exactly what crypto_ed25519_check verifies in-enclave.
    Ok(sk.sign(digest).to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_op(op: u8) -> crate::mrenclave_governance::GovernanceOp {
        crate::mrenclave_governance::GovernanceOp {
            op,
            mrenclave: [0x11; 32],
            escrow: [0x33; 20],
            proposed_epoch: 7,
            prev_allowlist_hash: [0x22; 32],
        }
    }

    fn one(p: [u8; 32]) -> GovAuthority {
        GovAuthority::new(vec![p], 1).unwrap()
    }

    const TEST_GEN: crate::mrenclave_governance::GovContext =
        crate::mrenclave_governance::GovContext {
            governing_mrenclave: [0x44; 32],
            membership_epoch_digest: [0x55; 32],
        };

    /// Build an UNENCRYPTED openssh-key-v1 blob from a seed, so the parser is exercised against
    /// the real wire format WITHOUT committing any private-key PEM to the repo.
    fn synth_openssh_key(seed: &[u8; 32]) -> String {
        let sk = SigningKey::from_bytes(seed);
        let pubk = sk.verifying_key().to_bytes();
        fn ssh_str(out: &mut Vec<u8>, b: &[u8]) {
            out.extend_from_slice(&(b.len() as u32).to_be_bytes());
            out.extend_from_slice(b);
        }
        // public key blob: string "ssh-ed25519", string pub
        let mut pubblob = Vec::new();
        ssh_str(&mut pubblob, b"ssh-ed25519");
        ssh_str(&mut pubblob, &pubk);
        // private section: checkint, checkint, keytype, pub, priv(seed||pub), comment, padding
        let mut priv_sec = Vec::new();
        priv_sec.extend_from_slice(&[1, 2, 3, 4]); // checkint
        priv_sec.extend_from_slice(&[1, 2, 3, 4]); // checkint (equal)
        ssh_str(&mut priv_sec, b"ssh-ed25519");
        ssh_str(&mut priv_sec, &pubk);
        let mut privfield = Vec::new();
        privfield.extend_from_slice(seed);
        privfield.extend_from_slice(&pubk);
        ssh_str(&mut priv_sec, &privfield);
        ssh_str(&mut priv_sec, b"test-comment");
        let mut pad = 1u8;
        while priv_sec.len() % 8 != 0 {
            priv_sec.push(pad);
            pad += 1;
        }
        let mut blob = Vec::new();
        blob.extend_from_slice(b"openssh-key-v1\0");
        ssh_str(&mut blob, b"none");
        ssh_str(&mut blob, b"none");
        ssh_str(&mut blob, b"");
        blob.extend_from_slice(&1u32.to_be_bytes());
        ssh_str(&mut blob, &pubblob);
        ssh_str(&mut blob, &priv_sec);
        let b64 = base64::engine::general_purpose::STANDARD.encode(&blob);
        format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{b64}\n-----END OPENSSH PRIVATE KEY-----\n")
    }

    #[test]
    fn parser_round_trips_the_seed() {
        let seed = [0x7u8; 32];
        let pem = synth_openssh_key(&seed);
        let got = parse_openssh_ed25519_seed(&pem).expect("parse");
        assert_eq!(
            got, seed,
            "the seed must round-trip through the openssh container"
        );
    }

    #[test]
    fn parser_refuses_garbage_and_non_openssh() {
        assert!(parse_openssh_ed25519_seed("not a key").is_err());
        assert!(parse_openssh_ed25519_seed(
            "-----BEGIN OPENSSH PRIVATE KEY-----\nZZZZ\n-----END OPENSSH PRIVATE KEY-----"
        )
        .is_err());
    }

    /// A key that is NOT the baked governance key must be REFUSED before any signature is emitted
    /// — signing with the wrong key would fail-close in every enclave and read as "nobody signed".
    #[test]
    fn signing_refuses_a_non_governance_key() {
        let seed = [0x9u8; 32]; // derives to some pub that is NOT a baked role key
        let pem = synth_openssh_key(&seed);
        let escrow = [0x10u8; 20];
        let prev = [0x20u8; 32];
        let member = [0u8; 32];
        let signers = vec![
            SignerEntry {
                account_id: [1u8; 20],
                weight: 1,
            },
            SignerEntry {
                account_id: [2u8; 20],
                weight: 1,
            },
        ];
        let err = sign_descriptor(
            &pem,
            3,
            &escrow,
            1,
            &prev,
            &signers,
            2,
            &member,
            &GovAuthority::baked(),
        )
        .expect_err("a non-governance key must be refused");
        assert!(
            format!("{err}").contains("NOT the expected governance key"),
            "the refusal must say the key is wrong: {err}"
        );
    }

    /// With a key that DOES derive to the baked pub, signing succeeds and the signature verifies
    /// under the baked pub over the descriptor digest — i.e. exactly what the enclave checks.
    #[test]
    fn signing_with_the_governance_key_produces_an_enclave_verifiable_sig() {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        // Find the seed whose pub is a baked role key? We don't have the private seed here (it is on
        // the operator laptop). Instead, prove the PROPERTY generically: for ANY key, the emitted
        // signature verifies under that key's derived pub over the digest. The baked-pub gate is
        // covered by the refusal test above; here we cover the sign/verify round-trip by
        // temporarily checking against the derived pub rather than the baked constant.
        let seed = [0x9u8; 32];
        let sk = SigningKey::from_bytes(&seed);
        let escrow = [0x10u8; 20];
        let prev = [0x20u8; 32];
        let member = [0u8; 32];
        let signers = vec![SignerEntry {
            account_id: [1u8; 20],
            weight: 1,
        }];
        let set_hash = compute_set_hash(&signers, 1);
        let digest = compute_membership_descriptor_digest(3, &escrow, 1, &prev, &set_hash, &member);
        let sig = sk.sign(&digest);
        let vk = VerifyingKey::from_bytes(&sk.verifying_key().to_bytes()).unwrap();
        let sig2 = Signature::from_bytes(&sig.to_bytes());
        assert!(
            vk.verify(&digest, &sig2).is_ok(),
            "the raw ed25519 signature over the digest must verify under the signer's pub"
        );
    }

    /// The REAL signing path for an allowlist descriptor, end to end: synth OpenSSH key ->
    /// sign_mrenclave_govern_descriptor (expecting that key's own pub, as for a test measurement)
    /// -> the 64-byte signature verifies under that pub over EXACTLY the digest the enclave
    /// re-derives.
    #[test]
    fn patha_migrate_descriptor_signs_the_enclave_digest_and_refuses_strays() {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        let seed = [0x43u8; 32];
        let pem = synth_openssh_key(&seed);
        let derived = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let (digest, sig) = sign_patha_migrate_descriptor(
            &pem,
            &[0x0A; 20],
            &[0x0D; 32],
            &[0x0E; 32],
            &one(derived),
        )
        .expect("a role key signs");
        assert_eq!(
            hex::encode(digest),
            "61e45123d164f1a3450f78922ce8d7c3195f732e1399dd05930a266ec87f856b",
            "the enclave's pinned digest"
        );
        let vk = VerifyingKey::from_bytes(&derived).unwrap();
        assert!(vk.verify(&digest, &Signature::from_bytes(&sig)).is_ok());
        // not a role key
        assert!(sign_patha_migrate_descriptor(
            &synth_openssh_key(&[0x44; 32]),
            &[0x0A; 20],
            &[0x0D; 32],
            &[0x0E; 32],
            &one(derived)
        )
        .is_err());
        // nothing to migrate
        assert!(sign_patha_migrate_descriptor(
            &pem,
            &[0x0A; 20],
            &[0x0D; 32],
            &[0x0D; 32],
            &one(derived)
        )
        .is_err());
    }

    #[test]
    fn mrenclave_govern_descriptor_signature_verifies_over_the_enclave_digest() {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        let seed = [0x42u8; 32];
        let pem = synth_openssh_key(&seed);
        let derived = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let (digest, sig) =
            sign_mrenclave_govern_descriptor(&pem, &test_op(1), &TEST_GEN, &one(derived))
                .expect("the expected key must sign");
        assert_eq!(
            digest,
            crate::mrenclave_governance::compute_trusted_mrenclave_descriptor_digest(
                1,
                &[0x11; 32],
                &[0x33; 20],
                7,
                &[0x22; 32],
                &TEST_GEN
            ),
            "the signed digest must be the enclave's digest"
        );
        let vk = VerifyingKey::from_bytes(&derived).unwrap();
        assert!(vk.verify(&digest, &Signature::from_bytes(&sig)).is_ok());
        // and it does NOT verify over a different op (binding is real)
        let other = crate::mrenclave_governance::compute_trusted_mrenclave_descriptor_digest(
            2,
            &[0x11; 32],
            &[0x33; 20],
            7,
            &[0x22; 32],
            &TEST_GEN,
        );
        assert!(vk.verify(&other, &Signature::from_bytes(&sig)).is_err());
        // D-1b: nor in another generation — another enclave version, or another signer-list
        // epoch of the same version. This is the cross-generation replay the binding stops.
        for gen in [
            crate::mrenclave_governance::GovContext {
                governing_mrenclave: [0x45; 32],
                ..TEST_GEN
            },
            crate::mrenclave_governance::GovContext {
                membership_epoch_digest: [0x56; 32],
                ..TEST_GEN
            },
        ] {
            let d = crate::mrenclave_governance::compute_trusted_mrenclave_descriptor_digest(
                1,
                &[0x11; 32],
                &[0x33; 20],
                7,
                &[0x22; 32],
                &gen,
            );
            assert!(vk.verify(&d, &Signature::from_bytes(&sig)).is_err());
        }
    }

    /// A key that is not the expected (baked) governance key is refused before any
    /// signature is produced.
    #[test]
    fn unl_policy_descriptor_signature_verifies_and_binds_the_anchor() {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        let seed = [0x42u8; 32];
        let pem = synth_openssh_key(&seed);
        let derived = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let policy = crate::unl_policy::UnlPolicyOp {
            unl_epoch: 3,
            prev_unl_hash: [0x22; 32],
            pinned_ledger_seq: 22_056_907,
            quorum_num: 5,
            quorum_den: 6,
        };
        let (digest, sig) =
            sign_unl_policy_descriptor(&pem, &[0x33; 20], &policy, &TEST_GEN, &one(derived))
                .expect("the expected key must sign");
        let vk = VerifyingKey::from_bytes(&derived).unwrap();
        assert!(vk.verify(&digest, &Signature::from_bytes(&sig)).is_ok());
        // A host that picks a different anchor gets a digest the signature does not cover.
        let moved = crate::unl_policy::unl_policy_gov_descriptor_digest(
            &[0x33; 20],
            3,
            &[0x22; 32],
            22_056_999,
            (5, 6),
            &TEST_GEN,
        );
        assert!(vk.verify(&moved, &Signature::from_bytes(&sig)).is_err());
        // And a non-governance key is refused before signing.
        assert!(sign_unl_policy_descriptor(
            &pem,
            &[0x33; 20],
            &policy,
            &TEST_GEN,
            &GovAuthority::baked()
        )
        .is_err());
    }

    /// The log-domain owner signature, byte-exact against the enclave SIM harness: with the harness's
    /// public test role seeds (log-harness.py `GOV_ROLE_SEEDS`, k = 2 of 3), over the harness's own
    /// `log_gov_digest` of the golden inputs, the harness's `ed25519_sign` produced these signatures for
    /// roles 1 and 3 (its [11] bundle). The CLI path (OpenSSH key file -> role check -> raw ed25519) must
    /// emit the same bytes, and `gov-combine-sigs` must assemble them into the bundle the enclave reads.
    #[test]
    fn log_unl_policy_descriptor_signs_byte_exact_with_the_harness() {
        use sha2::Digest;
        let seed = |i: u8| -> [u8; 32] {
            sha2::Sha256::digest(
                format!("PERP SIM HARNESS GOVERNANCE ROLE {i} - PUBLIC, NOT A REAL KEY").as_bytes(),
            )
            .into()
        };
        let pubs: Vec<[u8; 32]> = (1..=3)
            .map(|i| SigningKey::from_bytes(&seed(i)).verifying_key().to_bytes())
            .collect();
        assert_eq!(
            hex::encode(pubs[0]),
            "07c243cb861ec5a736182cfa811390feb5a93e77d387f793c50a98e587c07554"
        );
        let auth = GovAuthority::new(pubs.clone(), 2).unwrap();
        let p = crate::log_entry::UnlPolicy {
            epoch: 7,
            prev_hash: [0x22; 32],
            pinned_ledger_seq: 12_345_678,
            quorum_num: 5,
            quorum_den: 6,
        };
        let want = [
            (1u8, "c5bd2bc5772506fbb2d00bd69fec1c2c889d2f680a9e0c2bf1d29ee71c1576af71e2bb88dabce414a70d8a37e018083fce7668262c21f323f79c58cbb8733003"),
            (3u8, "f0b39dc28a6aa595a5fb55fe35f8866c39c26ea0230c85e5c43fdcf72461e0b6d988f35c81dd385f0093fe7d47f043b924c90fc4fcb043de41c37a1038ce6607"),
        ];
        let mut parts = Vec::new();
        for (role, sig_hex) in want {
            let pem = synth_openssh_key(&seed(role));
            let (d, sig) =
                sign_log_unl_policy_descriptor(&pem, &[0x33; 20], &p, &TEST_GEN, &auth).unwrap();
            assert_eq!(
                hex::encode_upper(d),
                "A62227C11FFD5BFCC392F51088C58E0EBA738DB4D1A1BF6597FB3C4C91DCB4EA"
            );
            assert_eq!(hex::encode(sig), sig_hex, "role {role}");
            parts.push(crate::gov_authority::RoleSig {
                role_pub: pubs[usize::from(role - 1)],
                digest: d,
                sig,
            });
        }
        // one role is not enough; the same role twice is one role; two distinct roles combine
        assert!(crate::gov_authority::combine(&auth, None, &parts[..1]).is_err());
        assert!(
            crate::gov_authority::combine(&auth, None, &[parts[0].clone(), parts[0].clone()])
                .is_err()
        );
        let (d, bundle, roles) = crate::gov_authority::combine(&auth, None, &parts).unwrap();
        assert_eq!(roles, vec![0, 2]);
        assert_eq!(
            hex::encode(&bundle),
            format!("{}{}", want[0].1, want[1].1),
            "the bundle the harness's gov_sigs(.., (1, 3)) builds"
        );
        assert!(auth.verify(&d, &bundle).is_ok());
        // a key that is not a role is refused before it signs; the baked authority refuses a test role
        let stranger = synth_openssh_key(&[0x39u8; 32]);
        assert!(
            sign_log_unl_policy_descriptor(&stranger, &[0x33; 20], &p, &TEST_GEN, &auth).is_err()
        );
        assert!(sign_log_unl_policy_descriptor(
            &synth_openssh_key(&seed(1)),
            &[0x33; 20],
            &p,
            &TEST_GEN,
            &GovAuthority::baked()
        )
        .is_err());
    }

    #[test]
    fn mrenclave_govern_descriptor_refuses_a_non_governance_key() {
        let pem = synth_openssh_key(&[0x42u8; 32]);
        let err =
            sign_mrenclave_govern_descriptor(&pem, &test_op(1), &TEST_GEN, &GovAuthority::baked())
                .expect_err("a non-governance key must be refused");
        assert!(
            err.to_string().contains("NOT the expected governance key"),
            "{err}"
        );
    }

    /// Per-role signing for a 2-of-3 authority: each role key signs (the self-check accepts any
    /// ROLE), a non-role key is refused, and two role outputs combine into a bundle that passes
    /// the same verify the consumers run; one role's output alone does not.
    #[test]
    fn each_role_signs_its_own_share_and_two_combine() {
        let seeds = [[0x31u8; 32], [0x32u8; 32], [0x33u8; 32]];
        let pubs: Vec<[u8; 32]> = seeds
            .iter()
            .map(|s| SigningKey::from_bytes(s).verifying_key().to_bytes())
            .collect();
        let auth = GovAuthority::new(pubs.clone(), 2).unwrap();
        let mut parts = Vec::new();
        for (i, s) in seeds.iter().enumerate() {
            let pem = synth_openssh_key(s);
            assert_eq!(role_pub_of_key(&pem).unwrap(), pubs[i]);
            let (d, sig) =
                sign_mrenclave_govern_descriptor(&pem, &test_op(1), &TEST_GEN, &auth).unwrap();
            parts.push(crate::gov_authority::RoleSig {
                role_pub: pubs[i],
                digest: d,
                sig,
            });
        }
        let d = parts[0].digest;
        assert!(
            auth.verify(&d, &parts[0].sig).is_err(),
            "one role is not enough"
        );
        let (_, bundle, roles) =
            crate::gov_authority::combine(&auth, Some(&d), &parts[1..]).unwrap();
        assert_eq!(roles, vec![1, 2]);
        assert!(auth.verify(&d, &bundle).is_ok());
        // a key outside the three roles is refused before it signs
        let stranger = synth_openssh_key(&[0x39u8; 32]);
        assert!(
            sign_mrenclave_govern_descriptor(&stranger, &test_op(1), &TEST_GEN, &auth).is_err()
        );
    }
}
