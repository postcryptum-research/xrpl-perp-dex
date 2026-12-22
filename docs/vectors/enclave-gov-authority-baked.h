/*
 * GOVERNANCE AUTHORITY — THE BAKE INPUT. Included ONCE, by membership_descriptor.cpp (non-SIM builds).
 *
 * This file is the only place the production governance authority is written down. It is a build
 * input in the reproducible-build sense: it is committed source, so every operator who rebuilds the
 * tag gets the same MRENCLAVE, and anyone can read which role keys and which threshold a
 * measurement trusts. It is deliberately NOT a make/docker argument: an argument would make the
 * measurement depend on a value that is not in the tree, which a reproducing operator cannot see.
 *
 * ROLES, NOT PEOPLE. Each entry is one governance ROLE, identified only by its ed25519 public key.
 * Nothing here knows who holds a role: one person may hold several role keys (each in its own
 * directory), and the enclave cannot and does not tell the difference. The threshold counts
 * DISTINCT role keys whose signatures verify (verify_membership_descriptor_authorization).
 *
 * How to change it. Generate the role keys offline (orchestrator repo, scripts/gov-roles.sh init),
 * print the snippet (scripts/gov-roles.sh bake-snippet), replace the table and the threshold below
 * in ONE reviewed PR together with the orchestrator's gov_authority.rs, then ship the new
 * measurement through a Path-A bump. The compile-time checks in membership_descriptor.cpp refuse a
 * table that is empty, over MEMBERSHIP_DESC_MAX_AUTH, or whose threshold is not a strict majority of
 * the roles (2k > n): a minority of roles must never be able to govern.
 *
 * CURRENT CONTENT — 2-of-3. Three role keys, threshold 2 (a strict majority). Role 1 is the
 * perp-roster governance key generated 2026-10-09 (ssh-ed25519,
 * SHA256:My3p11xdYYliROi9TG+FTMRiGrmn3+D0z6NPDivANCc), the only authority of every earlier
 * measurement. Roles 2 and 3 were generated 2026-12-22 by their holders, each on their own machine
 * (scripts/gov-roles.sh init); only the public keys left those machines. Any two distinct roles
 * authorize a descriptor; one role alone authorizes nothing.
 */
#ifndef GOV_AUTHORITY_BAKED_H
#define GOV_AUTHORITY_BAKED_H

#include <stdint.h>

static const uint8_t kMembershipGovPubs[][32] = {
    /* role 1 — b48bbc35… */
    {0xb4, 0x8b, 0xbc, 0x35, 0x33, 0x8d, 0xf4, 0x1a, 0x09, 0xeb, 0x32,
     0x0d, 0x18, 0xce, 0xf8, 0xff, 0x78, 0x89, 0xe4, 0x9b, 0x2e, 0x4b,
     0xbf, 0x21, 0x29, 0x55, 0x4a, 0x6d, 0xa1, 0x19, 0x5e, 0x65},
    /* role 2 — 6670b2d2… */
    {0x66, 0x70, 0xb2, 0xd2, 0xe1, 0xcc, 0x2d, 0xb7, 0xea, 0x6a, 0x22,
     0x03, 0xa1, 0x26, 0x6e, 0xc9, 0xcc, 0x2a, 0x8b, 0x3a, 0x6e, 0xc6,
     0xd3, 0x84, 0x0d, 0xb3, 0xcd, 0x7a, 0xcc, 0xd0, 0x75, 0x2a},
    /* role 3 — c45f5745… */
    {0xc4, 0x5f, 0x57, 0x45, 0x89, 0x9d, 0x96, 0xca, 0x75, 0xe6, 0xc1,
     0x4c, 0x0a, 0x40, 0x04, 0xe4, 0xac, 0x67, 0x38, 0x4a, 0x08, 0x4b,
     0x7b, 0xc3, 0xcc, 0xfe, 0x40, 0xc8, 0xf2, 0xf1, 0xc5, 0xcc},
};
static const uint32_t kMembershipGovThreshold = 2;

#endif /* GOV_AUTHORITY_BAKED_H */
