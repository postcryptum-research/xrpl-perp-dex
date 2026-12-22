//! The governance authority: a set of governance ROLE keys and a threshold of DISTINCT roles.
//!
//! Roles, not people. A role is identified only by its ed25519 public key (and, on the signer's
//! machine, by the directory that holds its private key). Nothing here knows who holds a role: one
//! person may hold several role keys, and the code never assumes either one person per role or that
//! as many people as roles exist. The threshold counts distinct role KEYS whose signatures verify.
//!
//! The baked set below must be byte-identical to the enclave's bake input
//! (`EthSignerEnclave/Enclave/gov_authority_baked.h`, `kMembershipGovPubs` + `kMembershipGovThreshold`):
//! the enclave is the authority for descriptors; this copy lets the operator tooling refuse early
//! and is the trust root of the operator roster (`operator_roster::load_baked`).
//!
//! Design and current content: 2-of-3 roles. Role 1 is the governance key of every earlier
//! measurement; roles 2 and 3 were generated 2026-12-22 by their holders on their own machines
//! (`scripts/gov-roles.sh init`). The enclave's copy of the bake input is kept verbatim in
//! `docs/vectors/enclave-gov-authority-baked.h`; a test below requires this table to match it.
//!
//! Descriptor signatures are raw ed25519 over a 32-byte digest (what the enclave's
//! `crypto_ed25519_check` verifies). A bundle is the concatenation of 64-byte signatures; `combine`
//! builds one (one signature per role, in role order) from per-role signature files.

use anyhow::{anyhow, bail, ensure, Context, Result};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use std::collections::BTreeSet;

/// Upper bound on roles and on signatures in a bundle — `MEMBERSHIP_DESC_MAX_AUTH` in the enclave.
pub const MAX_ROLES: usize = 16;

/// The baked role keys, in role order (role 1 first).
pub const BAKED_GOV_ROLE_PUBS: &[[u8; 32]] = &[
    // role 1 — b48bbc35…
    [
        0xb4, 0x8b, 0xbc, 0x35, 0x33, 0x8d, 0xf4, 0x1a, 0x09, 0xeb, 0x32, 0x0d, 0x18, 0xce, 0xf8,
        0xff, 0x78, 0x89, 0xe4, 0x9b, 0x2e, 0x4b, 0xbf, 0x21, 0x29, 0x55, 0x4a, 0x6d, 0xa1, 0x19,
        0x5e, 0x65,
    ],
    // role 2 — 6670b2d2…
    [
        0x66, 0x70, 0xb2, 0xd2, 0xe1, 0xcc, 0x2d, 0xb7, 0xea, 0x6a, 0x22, 0x03, 0xa1, 0x26, 0x6e,
        0xc9, 0xcc, 0x2a, 0x8b, 0x3a, 0x6e, 0xc6, 0xd3, 0x84, 0x0d, 0xb3, 0xcd, 0x7a, 0xcc, 0xd0,
        0x75, 0x2a,
    ],
    // role 3 — c45f5745…
    [
        0xc4, 0x5f, 0x57, 0x45, 0x89, 0x9d, 0x96, 0xca, 0x75, 0xe6, 0xc1, 0x4c, 0x0a, 0x40, 0x04,
        0xe4, 0xac, 0x67, 0x38, 0x4a, 0x08, 0x4b, 0x7b, 0xc3, 0xcc, 0xfe, 0x40, 0xc8, 0xf2, 0xf1,
        0xc5, 0xcc,
    ],
];

/// The baked threshold of distinct roles: 2 of 3.
pub const BAKED_GOV_THRESHOLD: usize = 2;

/// Shape rules every authority keeps, the same as the enclave's compile-time checks: 1..=MAX roles,
/// 1 <= k <= n, a strict majority (2k > n, so a minority of roles can never govern alone), and
/// every role key non-zero and distinct. Comparisons only; `2 * k` cannot overflow for k <= MAX.
const fn shape_ok(roles: &[[u8; 32]], k: usize) -> bool {
    let n = roles.len();
    if n == 0 || n > MAX_ROLES || k == 0 || k > n || 2 * k <= n {
        return false;
    }
    let mut i = 0;
    while i < n {
        let mut nonzero = false;
        let mut b = 0;
        while b < 32 {
            if roles[i][b] != 0 {
                nonzero = true;
            }
            b += 1;
        }
        if !nonzero {
            return false;
        }
        let mut j = 0;
        while j < i {
            let mut same = true;
            let mut b = 0;
            while b < 32 {
                if roles[i][b] != roles[j][b] {
                    same = false;
                }
                b += 1;
            }
            if same {
                return false;
            }
            j += 1;
        }
        i += 1;
    }
    true
}

// A broken baked table does not compile.
const _: () = assert!(
    shape_ok(BAKED_GOV_ROLE_PUBS, BAKED_GOV_THRESHOLD),
    "baked governance authority violates its shape rules"
);

/// A governance authority: role keys (role i+1 at index i) and the threshold of distinct roles.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GovAuthority {
    roles: Vec<[u8; 32]>,
    threshold: usize,
}

impl GovAuthority {
    /// The authority compiled into this binary.
    pub fn baked() -> Self {
        Self {
            roles: BAKED_GOV_ROLE_PUBS.to_vec(),
            threshold: BAKED_GOV_THRESHOLD,
        }
    }

    /// An explicit authority (a test measurement's, or a test). Refuses a shape the enclave would
    /// not compile.
    pub fn new(roles: Vec<[u8; 32]>, threshold: usize) -> Result<Self> {
        ensure!(
            shape_ok(&roles, threshold),
            "invalid governance authority: {} role key(s), threshold {threshold} — need 1..={MAX_ROLES} \
             distinct non-zero keys and a threshold that is a strict majority (2k > n, k <= n)",
            roles.len()
        );
        Ok(Self { roles, threshold })
    }

    /// The smallest strict-majority threshold for `n` roles (1 of 1, 2 of 3, 3 of 5).
    pub fn majority(n: usize) -> usize {
        n / 2 + 1
    }

    pub fn roles(&self) -> &[[u8; 32]] {
        &self.roles
    }

    pub fn threshold(&self) -> usize {
        self.threshold
    }

    /// 0-based index of the role whose key is `pubkey`, if it is a role.
    pub fn role_of(&self, pubkey: &[u8; 32]) -> Option<usize> {
        self.roles.iter().position(|r| r == pubkey)
    }

    /// The set of DISTINCT roles (0-based) with a signature in `sigs` over `digest`. Mirrors the
    /// enclave's `verify_membership_descriptor_authorization`: a malformed bundle (empty, not a
    /// multiple of 64, over `MAX_ROLES` signatures) is refused; a signature may sit anywhere; the
    /// same role twice counts once; a signature by a non-role key or over another digest counts
    /// for nothing.
    pub fn approving_roles(&self, digest: &[u8; 32], sigs: &[u8]) -> Result<BTreeSet<usize>> {
        ensure!(
            !sigs.is_empty() && sigs.len() % 64 == 0,
            "a signature bundle is a non-empty concatenation of 64-byte signatures (got {} bytes)",
            sigs.len()
        );
        let n_sigs = sigs.len() / 64;
        ensure!(
            n_sigs <= MAX_ROLES,
            "{n_sigs} signatures: a bundle carries at most {MAX_ROLES}"
        );
        let mut approved = BTreeSet::new();
        for (i, role) in self.roles.iter().enumerate() {
            let Ok(vk) = VerifyingKey::from_bytes(role) else {
                continue;
            };
            let hit = sigs.chunks_exact(64).any(|s| {
                let mut a = [0u8; 64];
                a.copy_from_slice(s);
                vk.verify(digest, &Signature::from_bytes(&a)).is_ok()
            });
            if hit {
                approved.insert(i);
            }
        }
        Ok(approved)
    }

    /// Ok iff at least `threshold` distinct roles signed `digest` in `sigs`.
    pub fn verify(&self, digest: &[u8; 32], sigs: &[u8]) -> Result<()> {
        let got = self.approving_roles(digest, sigs)?;
        ensure!(
            got.len() >= self.threshold,
            "{} of the required {} distinct governance roles signed this descriptor{}",
            got.len(),
            self.threshold,
            if got.is_empty() {
                String::new()
            } else {
                format!(
                    " (roles {})",
                    got.iter()
                        .map(|i| (i + 1).to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            }
        );
        Ok(())
    }
}

/// One role's signature over one descriptor digest, as written by a sign command (`--sig-out`) and
/// read by `gov-combine-sigs`. A small text file; nothing in it is secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleSig {
    pub role_pub: [u8; 32],
    pub digest: [u8; 32],
    pub sig: [u8; 64],
}

const ROLE_SIG_HEADER: &str = "perp-gov-role-sig v1";

impl RoleSig {
    pub fn render(&self) -> String {
        format!(
            "{ROLE_SIG_HEADER}\nrole_pub {}\ndigest {}\nsig {}\n",
            hex::encode(self.role_pub),
            hex::encode(self.digest),
            hex::encode(self.sig)
        )
    }

    pub fn parse(text: &str) -> Result<Self> {
        let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
        ensure!(
            lines.next() == Some(ROLE_SIG_HEADER),
            "not a role signature file (missing `{ROLE_SIG_HEADER}`)"
        );
        let mut field = |name: &str, len: usize| -> Result<Vec<u8>> {
            let l = lines
                .next()
                .ok_or_else(|| anyhow!("role signature file: missing `{name}`"))?;
            let v = l
                .strip_prefix(name)
                .and_then(|r| r.strip_prefix(' '))
                .ok_or_else(|| anyhow!("role signature file: expected `{name} <hex>`"))?;
            let b = hex::decode(v.trim()).with_context(|| format!("`{name}` is not hex"))?;
            ensure!(b.len() == len, "`{name}` must be {len} bytes");
            Ok(b)
        };
        let role_pub: [u8; 32] = field("role_pub", 32)?.try_into().expect("32");
        let digest: [u8; 32] = field("digest", 32)?.try_into().expect("32");
        let sig: [u8; 64] = field("sig", 64)?.try_into().expect("64");
        ensure!(
            lines.next().is_none(),
            "role signature file: trailing content"
        );
        Ok(Self {
            role_pub,
            digest,
            sig,
        })
    }
}

/// Assemble a bundle from per-role signatures. Fail closed: every input must be over the SAME
/// digest (and equal `expect_digest` when given), by a key that IS a role, and must verify; a role
/// given twice counts once (an identical repeat is dropped, a conflicting one is refused). The
/// bundle needs at least `threshold` distinct roles and is emitted in role order, one signature per
/// role. Returns (digest, bundle bytes, the 0-based roles included).
pub fn combine(
    authority: &GovAuthority,
    expect_digest: Option<&[u8; 32]>,
    parts: &[RoleSig],
) -> Result<([u8; 32], Vec<u8>, Vec<usize>)> {
    let first = parts
        .first()
        .ok_or_else(|| anyhow!("no role signatures to combine"))?;
    let digest = first.digest;
    if let Some(e) = expect_digest {
        ensure!(
            *e == digest,
            "the role signatures are over {}, expected {}",
            hex::encode(digest),
            hex::encode(e)
        );
    }
    let mut by_role: Vec<Option<[u8; 64]>> = vec![None; authority.roles().len()];
    for (n, p) in parts.iter().enumerate() {
        ensure!(
            p.digest == digest,
            "signature #{} is over a different descriptor ({} vs {})",
            n + 1,
            hex::encode(p.digest),
            hex::encode(digest)
        );
        let role = authority.role_of(&p.role_pub).ok_or_else(|| {
            anyhow!(
                "signature #{} is by {}, which is not a governance role key",
                n + 1,
                hex::encode(p.role_pub)
            )
        })?;
        let vk = VerifyingKey::from_bytes(&p.role_pub)
            .map_err(|e| anyhow!("role {} key is not a valid ed25519 point: {e}", role + 1))?;
        vk.verify(&digest, &Signature::from_bytes(&p.sig))
            .map_err(|_| anyhow!("signature #{} by role {} does not verify", n + 1, role + 1))?;
        match by_role[role] {
            None => by_role[role] = Some(p.sig),
            Some(prev) if prev == p.sig => {} // the same file given twice
            Some(_) => bail!("role {} appears twice with different signatures", role + 1),
        }
    }
    let roles: Vec<usize> = (0..by_role.len())
        .filter(|i| by_role[*i].is_some())
        .collect();
    ensure!(
        roles.len() >= authority.threshold(),
        "{} distinct governance role(s) signed; {} required",
        roles.len(),
        authority.threshold()
    );
    let bundle: Vec<u8> = by_role.iter().flatten().flat_map(|s| s.to_vec()).collect();
    // The emitted bundle must pass the same check the consumer runs.
    authority.verify(&digest, &bundle)?;
    Ok((digest, bundle, roles))
}

const SSHSIG_BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const SSHSIG_END: &str = "-----END SSH SIGNATURE-----";

/// Split a roster signature BUNDLE — one armored SSHSIG per role, concatenated — into its blocks
/// (each with its markers). Fail closed: no block, more blocks than `MAX_ROLES`, an unterminated
/// block, or anything but whitespace between blocks is refused. A single-signature file (the
/// format every roster signature had so far) is a bundle of one.
pub fn split_sshsig_blocks(text: &str) -> Result<Vec<String>> {
    let mut blocks = Vec::new();
    let mut rest = text;
    loop {
        let Some(b) = rest.find(SSHSIG_BEGIN) else {
            ensure!(
                rest.trim().is_empty(),
                "unexpected content after the last SSH signature"
            );
            break;
        };
        ensure!(
            rest[..b].trim().is_empty(),
            "unexpected content before an SSH signature"
        );
        let after = &rest[b..];
        let e = after
            .find(SSHSIG_END)
            .ok_or_else(|| anyhow!("an SSH signature block is not terminated"))?;
        let end = e + SSHSIG_END.len();
        let block = &after[..end];
        ensure!(
            !block[SSHSIG_BEGIN.len()..].contains(SSHSIG_BEGIN),
            "nested SSH signature marker"
        );
        blocks.push(format!("{block}\n"));
        ensure!(
            blocks.len() <= MAX_ROLES,
            "more than {MAX_ROLES} SSH signatures in one bundle"
        );
        rest = &after[end..];
    }
    ensure!(!blocks.is_empty(), "no SSH signature in the signature file");
    Ok(blocks)
}

/// The ed25519 key that made an armored SSHSIG (the `publickey` field of the SSHSIG blob). `None`
/// for anything that is not a well-formed SSHSIG by an ssh-ed25519 key. Identifies WHICH role a
/// block claims to be; the signature itself is still verified by `ssh-keygen -Y verify` against
/// that role's key.
pub fn sshsig_signer_ed25519(block: &str) -> Option<[u8; 32]> {
    use base64::Engine;
    let b = block.find(SSHSIG_BEGIN)? + SSHSIG_BEGIN.len();
    let e = block[b..].find(SSHSIG_END)? + b;
    let b64: String = block[b..e].chars().filter(|c| !c.is_whitespace()).collect();
    let blob = base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .ok()?;
    let rd_u32 = |at: usize| -> Option<usize> {
        let s: [u8; 4] = blob.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some(u32::from_be_bytes(s) as usize)
    };
    // "SSHSIG" magic (6 bytes, no length prefix), uint32 version, string publickey, ...
    if blob.get(0..6)? != b"SSHSIG" {
        return None;
    }
    let _version = rd_u32(6)?;
    let pk_len = rd_u32(10)?;
    let pk_start = 14usize;
    let pk = blob.get(pk_start..pk_start.checked_add(pk_len)?)?;
    // publickey = string "ssh-ed25519" || string key(32)
    let alen = {
        let s: [u8; 4] = pk.get(0..4)?.try_into().ok()?;
        u32::from_be_bytes(s) as usize
    };
    let aend = 4usize.checked_add(alen)?;
    if pk.get(4..aend)? != b"ssh-ed25519" {
        return None;
    }
    let klen = {
        let s: [u8; 4] = pk.get(aend..aend.checked_add(4)?)?.try_into().ok()?;
        u32::from_be_bytes(s) as usize
    };
    let kstart = aend.checked_add(4)?;
    let kend = kstart.checked_add(klen)?;
    if klen != 32 || kend != pk.len() {
        return None;
    }
    pk.get(kstart..kend)?.try_into().ok()
}

/// An OpenSSH public-key line (`ssh-ed25519 <base64>`) for a raw ed25519 key.
pub fn ed25519_ssh_pub_line(raw: &[u8; 32]) -> String {
    use base64::Engine;
    let algo = b"ssh-ed25519";
    let mut blob = Vec::with_capacity(4 + algo.len() + 4 + 32);
    blob.extend_from_slice(&(algo.len() as u32).to_be_bytes());
    blob.extend_from_slice(algo);
    blob.extend_from_slice(&32u32.to_be_bytes());
    blob.extend_from_slice(raw);
    format!(
        "ssh-ed25519 {}",
        base64::engine::general_purpose::STANDARD.encode(blob)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn key(i: u8) -> SigningKey {
        SigningKey::from_bytes(&[i; 32])
    }
    fn pubk(i: u8) -> [u8; 32] {
        key(i).verifying_key().to_bytes()
    }
    fn sig(i: u8, d: &[u8; 32]) -> [u8; 64] {
        key(i).sign(d).to_bytes()
    }
    fn auth23() -> GovAuthority {
        GovAuthority::new(vec![pubk(1), pubk(2), pubk(3)], 2).unwrap()
    }
    const D: [u8; 32] = [0x5a; 32];
    const OTHER: [u8; 32] = [0xa5; 32];
    fn cat(s: &[[u8; 64]]) -> Vec<u8> {
        s.iter().flat_map(|x| x.to_vec()).collect()
    }

    #[test]
    fn baked_authority_is_two_of_three() {
        let a = GovAuthority::baked();
        assert_eq!(a.threshold(), 2, "2 of 3");
        let hex: Vec<String> = a.roles().iter().map(hex::encode).collect();
        assert_eq!(
            hex,
            [
                "b48bbc35338df41a09eb320d18cef8ff7889e49b2e4bbf2129554a6da1195e65",
                "6670b2d2e1cc2db7ea6a2203a1266ec9cc2a8b3a6ec6d3840db3cd7accd0752a",
                "c45f5745899d96ca75e6c14c0a4004e4ac67384a084b7bc3ccfe40c8f2f1c5cc",
            ]
        );
        assert!(shape_ok(a.roles(), a.threshold()));
    }

    /// The enclave's bake input, as committed in the enclave repository, parsed the way a reader
    /// would: the byte literals of `kMembershipGovPubs` (comments stripped) and the
    /// `kMembershipGovThreshold` value. The orchestrator's table must be the same keys in the same
    /// order at the same threshold, or the tooling would accept what the enclave refuses (or the
    /// reverse).
    #[test]
    fn baked_authority_equals_the_enclave_bake_input() {
        let src = include_str!("../../docs/vectors/enclave-gov-authority-baked.h");
        let mut code = String::new();
        let mut rest = src;
        while let Some(i) = rest.find("/*") {
            code.push_str(&rest[..i]);
            let j = rest[i..].find("*/").expect("unterminated comment") + i + 2;
            rest = &rest[j..];
        }
        code.push_str(rest);
        let t = code.find("kMembershipGovPubs").expect("table");
        let body = &code[t..t + code[t..].find("};").expect("table end")];
        let bytes: Vec<u8> = body
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter_map(|w| w.strip_prefix("0x"))
            .map(|h| u8::from_str_radix(h, 16).expect("hex byte"))
            .collect();
        assert_eq!(bytes.len() % 32, 0, "whole 32-byte keys");
        let enclave_roles: Vec<[u8; 32]> = bytes
            .chunks(32)
            .map(|c| c.try_into().expect("32"))
            .collect();
        let k_at = code.find("kMembershipGovThreshold =").expect("threshold") + 25;
        let k: usize = code[k_at..]
            .trim_start()
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .and_then(|d| d.parse().ok())
            .expect("threshold value");
        assert_eq!(
            enclave_roles, BAKED_GOV_ROLE_PUBS,
            "role keys differ from the enclave's"
        );
        assert_eq!(
            k, BAKED_GOV_THRESHOLD,
            "threshold differs from the enclave's"
        );
    }

    #[test]
    fn two_of_three_counts_distinct_roles_only() {
        let a = auth23();
        // 0 signatures: malformed.
        assert!(a.verify(&D, &[]).is_err());
        // 1 signature: any single role refuses.
        for r in 1..=3 {
            assert!(a.verify(&D, &sig(r, &D)).is_err(), "role {r} alone");
        }
        // 2 distinct roles, every pair and order.
        for x in 1..=3u8 {
            for y in 1..=3u8 {
                if x != y {
                    assert!(a.verify(&D, &cat(&[sig(x, &D), sig(y, &D)])).is_ok());
                }
            }
        }
        // 3 roles.
        assert!(a
            .verify(&D, &cat(&[sig(1, &D), sig(2, &D), sig(3, &D)]))
            .is_ok());
        // the same role twice / three times counts once.
        assert!(a.verify(&D, &cat(&[sig(1, &D), sig(1, &D)])).is_err());
        assert!(a
            .verify(&D, &cat(&[sig(1, &D), sig(1, &D), sig(1, &D)]))
            .is_err());
        // one role + one foreign key.
        assert!(a.verify(&D, &cat(&[sig(1, &D), sig(9, &D)])).is_err());
        // a foreign signature next to two roles is ignored.
        assert!(a
            .verify(&D, &cat(&[sig(9, &D), sig(2, &D), sig(3, &D)]))
            .is_ok());
        // two roles over a different descriptor; one here + one elsewhere.
        assert!(a
            .verify(&D, &cat(&[sig(1, &OTHER), sig(2, &OTHER)]))
            .is_err());
        assert!(a.verify(&D, &cat(&[sig(1, &D), sig(2, &OTHER)])).is_err());
        // extra signatures are ignored: one role among four refuses, two roles among four pass.
        assert!(a
            .verify(&D, &cat(&[sig(9, &D), sig(1, &D), sig(1, &D), sig(9, &D)]))
            .is_err());
        assert!(a
            .verify(&D, &cat(&[sig(9, &D), sig(1, &D), sig(1, &D), sig(3, &D)]))
            .is_ok());
        // over MAX_ROLES signatures is malformed.
        let many: Vec<[u8; 64]> = (0..=MAX_ROLES).map(|_| sig(1, &D)).collect();
        assert!(a.verify(&D, &cat(&many)).is_err());
        // not a multiple of 64.
        let mut odd = cat(&[sig(1, &D), sig(2, &D)]);
        odd.pop();
        assert!(a.verify(&D, &odd).is_err());
    }

    #[test]
    fn authority_shape_is_enforced() {
        assert!(GovAuthority::new(vec![], 1).is_err(), "no roles");
        assert!(GovAuthority::new(vec![pubk(1)], 0).is_err(), "k = 0");
        assert!(GovAuthority::new(vec![pubk(1)], 2).is_err(), "k > n");
        assert!(
            GovAuthority::new(vec![pubk(1), pubk(2), pubk(3)], 1).is_err(),
            "1-of-3 is a minority"
        );
        assert!(
            GovAuthority::new(vec![pubk(1), pubk(2), pubk(3), pubk(4)], 2).is_err(),
            "2-of-4 is not a strict majority"
        );
        assert!(
            GovAuthority::new(vec![pubk(1), pubk(1), pubk(3)], 2).is_err(),
            "duplicate role key"
        );
        assert!(
            GovAuthority::new(vec![pubk(1), [0u8; 32], pubk(3)], 2).is_err(),
            "zero role key"
        );
        assert!(GovAuthority::new(vec![[7u8; 32]; MAX_ROLES + 1], 9).is_err());
        assert_eq!(GovAuthority::majority(1), 1);
        assert_eq!(GovAuthority::majority(3), 2);
        assert_eq!(GovAuthority::majority(5), 3);
    }

    fn rs(i: u8, d: &[u8; 32]) -> RoleSig {
        RoleSig {
            role_pub: pubk(i),
            digest: *d,
            sig: sig(i, d),
        }
    }

    #[test]
    fn role_sig_file_round_trips_and_refuses_junk() {
        let r = rs(2, &D);
        assert_eq!(RoleSig::parse(&r.render()).unwrap(), r);
        assert!(RoleSig::parse("nonsense").is_err());
        assert!(RoleSig::parse(&(r.render() + "extra 00\n")).is_err());
        let short = r.render().replace(&hex::encode(r.sig), "00");
        assert!(RoleSig::parse(&short).is_err());
    }

    #[test]
    fn combine_builds_a_two_of_three_bundle_in_role_order() {
        let a = auth23();
        let (d, bundle, roles) = combine(&a, Some(&D), &[rs(3, &D), rs(1, &D)]).unwrap();
        assert_eq!(d, D);
        assert_eq!(roles, vec![0, 2]);
        assert_eq!(bundle, cat(&[sig(1, &D), sig(3, &D)]), "role order");
        assert!(a.verify(&D, &bundle).is_ok());
        // all three
        let (_, b3, r3) = combine(&a, None, &[rs(1, &D), rs(2, &D), rs(3, &D)]).unwrap();
        assert_eq!(r3, vec![0, 1, 2]);
        assert_eq!(b3.len(), 192);
    }

    #[test]
    fn combine_fails_closed() {
        let a = auth23();
        // nothing
        assert!(combine(&a, None, &[]).is_err());
        // one role
        assert!(combine(&a, None, &[rs(1, &D)]).is_err());
        // the same role twice (same file twice) is one role
        assert!(combine(&a, None, &[rs(1, &D), rs(1, &D)]).is_err());
        // a foreign key
        assert!(combine(&a, None, &[rs(1, &D), rs(9, &D)]).is_err());
        // mixed digests
        assert!(combine(&a, None, &[rs(1, &D), rs(2, &OTHER)]).is_err());
        // the wrong expected digest
        assert!(combine(&a, Some(&OTHER), &[rs(1, &D), rs(2, &D)]).is_err());
        // a role file whose signature does not verify
        let mut bad = rs(2, &D);
        bad.sig[0] ^= 1;
        assert!(combine(&a, None, &[rs(1, &D), bad.clone()]).is_err());
        // ...even next to two good roles: a bad file is refused, never silently dropped
        assert!(combine(&a, None, &[rs(1, &D), rs(3, &D), bad]).is_err());
        // a role file claiming role 2's key with role 1's signature
        let forged = RoleSig {
            role_pub: pubk(2),
            digest: D,
            sig: sig(1, &D),
        };
        assert!(combine(&a, None, &[rs(1, &D), forged]).is_err());
    }

    #[test]
    fn sshsig_bundle_split_is_strict() {
        let blk = |body: &str| format!("{SSHSIG_BEGIN}\n{body}\n{SSHSIG_END}\n");
        assert_eq!(split_sshsig_blocks(&blk("AAAA")).unwrap().len(), 1);
        assert_eq!(
            split_sshsig_blocks(&(blk("AAAA") + "\n" + &blk("BBBB")))
                .unwrap()
                .len(),
            2
        );
        assert!(split_sshsig_blocks("").is_err(), "no block");
        assert!(split_sshsig_blocks("junk\n").is_err(), "no block");
        assert!(
            split_sshsig_blocks(&("junk\n".to_string() + &blk("AAAA"))).is_err(),
            "junk before"
        );
        assert!(
            split_sshsig_blocks(&(blk("AAAA") + "junk")).is_err(),
            "junk after"
        );
        assert!(
            split_sshsig_blocks(&format!("{SSHSIG_BEGIN}\nAAAA\n")).is_err(),
            "unterminated"
        );
        assert!(
            split_sshsig_blocks(&blk(&format!("AAAA\n{SSHSIG_BEGIN}\nBBBB"))).is_err(),
            "nested"
        );
        let many: String = (0..=MAX_ROLES).map(|_| blk("AAAA")).collect();
        assert!(split_sshsig_blocks(&many).is_err(), "over MAX_ROLES");
        assert_eq!(sshsig_signer_ed25519(&blk("AAAA")), None, "not an SSHSIG");
    }

    #[test]
    fn ssh_pub_line_is_the_openssh_encoding() {
        // The deployed operator.pub line of role 1.
        assert_eq!(
            ed25519_ssh_pub_line(&BAKED_GOV_ROLE_PUBS[0]),
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILSLvDUzjfQaCesyDRjO+P94ieSbLku/ISlVSm2hGV5l"
        );
    }
}
