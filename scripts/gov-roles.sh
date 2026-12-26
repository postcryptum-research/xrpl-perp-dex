#!/usr/bin/env bash
# gov-roles.sh — practise and run the 2-of-3 governance ROLE signing flow.
#
# ROLES vs PEOPLE. A governance role is one ed25519 key in its own directory. The enclave and the
# orchestrator only ever see role KEYS; they never know who holds them. One person may hold several
# role directories (today one person runs `sign` three times, once per role dir; later one person
# runs it for two roles and another for the third). Nothing here assumes one person per role, or
# that as many people as roles exist. A signature counts once per role KEY, whoever ran it.
#
# Layout (default base ~/.secrets/perp-dex-xrpl):
#   <base>/gov-role-1/gov-role.key      private key, 0600, never printed
#   <base>/gov-role-1/gov-role.key.pub  public key
#   <base>/gov-role-2/...  <base>/gov-role-3/...
#
# Commands:
#   init [--base DIR] [--count N]        create gov-role-1..N under DIR (refuses to overwrite)
#   init --role-dir DIR                  create ONE role dir (e.g. on the other person's machine)
#   pubkeys --role-dir DIR ...           print each role's public key (hex + OpenSSH line)
#   bake-snippet --threshold K --role-dir DIR ...
#                                        print the enclave (C) and orchestrator (Rust) tables for a bake PR
#   sign --role-dir DIR --sig-dir OUT -- <orchestrator sign subcommand> [args...]
#                                        run ONE role's descriptor signature; writes OUT/<role>.sig
#   combine --sig-dir OUT [-- extra gov-combine-sigs args]
#                                        assemble OUT/*.sig into the bundle (>= threshold distinct roles)
#   sign-join-ticket --role-dir DIR --sig-dir OUT --request FILE [-- extra args]
#                                        ONE role's signature over a joining node's governance join
#                                        ticket (FILE = the JSON `join-ticket-pending` printed on that
#                                        node): shows every signed field (escrow, epoch, set, joiner,
#                                        the node enclave's join nonce) and writes OUT/<role>.sig
#   sign-roster --role-dir DIR --roster FILE
#                                        ONE role's SSHSIG over the roster; writes FILE.<role>.rolesig
#   combine-roster --roster FILE         concatenate FILE.*.rolesig into FILE.sig (the orchestrator's
#                                        loader then requires >= threshold distinct baked roles)
#
# The orchestrator binary is $PERP_ORCH_BIN (default: perp-dex-orchestrator on PATH).
#
# Practice on one laptop (one person, three roles):
#   scripts/gov-roles.sh init                                   # once; the owner, not CI
#   for r in 1 2 3; do
#     scripts/gov-roles.sh sign --role-dir ~/.secrets/perp-dex-xrpl/gov-role-$r --sig-dir ./sigs -- \
#       sign-mrenclave-govern-descriptor --op add --mrenclave ... --escrow ... ...
#   done
#   scripts/gov-roles.sh combine --sig-dir ./sigs               # prints descriptor_sigs_hex
#
# Any role sign subcommand works the same way: sign-descriptor-digest, sign-mrenclave-govern-descriptor,
# sign-unl-policy-descriptor (a node's own chain), sign-log-unl-policy-descriptor (the replicated log's
# UNL trust dials), sign-log-genesis-descriptor.
set -euo pipefail
umask 077

ORCH="${PERP_ORCH_BIN:-perp-dex-orchestrator}"
ROLE_KEY="gov-role.key"
ROSTER_NS="perp-roster"

die() { echo "gov-roles: $*" >&2; exit 2; }

need() { command -v "$1" >/dev/null 2>&1 || die "missing tool: $1"; }

# hex of the raw 32-byte ed25519 key in an OpenSSH public-key line (stdin)
pub_hex() {
    local b64
    b64="$(awk '{ for (i = 1; i <= NF; i++) if ($i == "ssh-ed25519") { print $(i + 1); exit } }')"
    [ -n "$b64" ] || die "not an ssh-ed25519 public key"
    printf '%s' "$b64" | base64 -d | tail -c 32 | od -An -tx1 | tr -d ' \n'
}

role_name() { basename "$(cd "$1" && pwd)"; }

check_role_dir() {
    local d="$1"
    [ -d "$d" ] || die "no role dir $d"
    [ -f "$d/$ROLE_KEY" ] || die "no $ROLE_KEY in $d"
    [ -f "$d/$ROLE_KEY.pub" ] || die "no $ROLE_KEY.pub in $d"
    local mode
    mode="$(stat -c '%a' "$d/$ROLE_KEY")"
    [ "$mode" = "600" ] || [ "$mode" = "400" ] || die "$d/$ROLE_KEY is mode $mode; expected 0600"
}

make_role() {
    local d="$1" name
    need ssh-keygen
    [ -e "$d/$ROLE_KEY" ] && die "$d/$ROLE_KEY exists — refusing to overwrite a role key"
    mkdir -p "$d"
    chmod 700 "$d"
    name="$(role_name "$d")"
    # -q: no fingerprint/randomart on stdout. Unencrypted (testnet practice); the key never prints.
    ssh-keygen -q -t ed25519 -N "" -C "$name" -f "$d/$ROLE_KEY" </dev/null >/dev/null
    chmod 600 "$d/$ROLE_KEY"
    chmod 644 "$d/$ROLE_KEY.pub"
    printf '%s  %s\n' "$name" "$(pub_hex < "$d/$ROLE_KEY.pub")"
}

cmd_init() {
    local base="$HOME/.secrets/perp-dex-xrpl" count=3 one=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --base) base="$2"; shift 2 ;;
            --count) count="$2"; shift 2 ;;
            --role-dir) one="$2"; shift 2 ;;
            *) die "init: unknown argument $1" ;;
        esac
    done
    if [ -n "$one" ]; then
        make_role "$one"
        return
    fi
    case "$count" in ''|*[!0-9]*) die "--count must be a number" ;; esac
    [ "$count" -ge 1 ] && [ "$count" -le 16 ] || die "--count must be 1..16"
    for ((i = 1; i <= count; i++)); do
        [ -e "$base/gov-role-$i/$ROLE_KEY" ] && die "$base/gov-role-$i already holds a key — refusing"
    done
    echo "role        public key (hex) — give these to the bake PR; the private keys stay in their dirs"
    for ((i = 1; i <= count; i++)); do
        make_role "$base/gov-role-$i"
    done
}

cmd_pubkeys() {
    [ $# -gt 0 ] || die "pubkeys: need --role-dir DIR ..."
    while [ $# -gt 0 ]; do
        [ "$1" = "--role-dir" ] || die "pubkeys: unknown argument $1"
        [ -f "$2/$ROLE_KEY.pub" ] || die "no $ROLE_KEY.pub in $2"
        printf '%s  %s\n    %s\n' "$(role_name "$2")" "$(pub_hex < "$2/$ROLE_KEY.pub")" \
            "$(awk '{ print $1, $2 }' "$2/$ROLE_KEY.pub")"
        shift 2
    done
}

cmd_bake_snippet() {
    local k="" dirs=()
    while [ $# -gt 0 ]; do
        case "$1" in
            --threshold) k="$2"; shift 2 ;;
            --role-dir) dirs+=("$2"); shift 2 ;;
            *) die "bake-snippet: unknown argument $1" ;;
        esac
    done
    local n=${#dirs[@]}
    case "$k" in ''|*[!0-9]*) die "--threshold must be a number" ;; esac
    [ "$n" -ge 1 ] || die "bake-snippet: need --role-dir DIR ..."
    # Same rule as the compile-time checks: 1 <= k <= n, 2k > n.
    [ "$k" -ge 1 ] && [ "$k" -le "$n" ] && [ $((2 * k)) -gt "$n" ] \
        || die "threshold $k of $n roles is not a strict majority (need 1 <= k <= n and 2k > n)"
    local hexes=() i h
    for i in "${!dirs[@]}"; do
        h="$(pub_hex < "${dirs[$i]}/$ROLE_KEY.pub")"
        [ ${#h} -eq 64 ] || die "bad public key in ${dirs[$i]}"
        for prev in "${hexes[@]:-}"; do [ "$prev" != "$h" ] || die "duplicate role key ${dirs[$i]}"; done
        hexes+=("$h")
    done
    echo "/* --- EthSignerEnclave/Enclave/gov_authority_baked.h --- */"
    echo "static const uint8_t kMembershipGovPubs[][32] = {"
    for i in "${!hexes[@]}"; do
        echo "    /* role $((i + 1)) — ${hexes[$i]:0:8}… */"
        echo "    {$(printf '%s' "${hexes[$i]}" | sed 's/../0x&, /g; s/, $//')},"
    done
    echo "};"
    echo "static const uint32_t kMembershipGovThreshold = $k;"
    echo
    echo "// --- orchestrator/src/gov_authority.rs ---"
    echo "pub const BAKED_GOV_ROLE_PUBS: &[[u8; 32]] = &["
    for i in "${!hexes[@]}"; do
        echo "    // role $((i + 1)) — ${hexes[$i]:0:8}…"
        echo "    [$(printf '%s' "${hexes[$i]}" | sed 's/../0x&, /g; s/, $//')],"
    done
    echo "];"
    echo "pub const BAKED_GOV_THRESHOLD: usize = $k;"
}

cmd_sign() {
    local dir="" out=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --role-dir) dir="$2"; shift 2 ;;
            --sig-dir) out="$2"; shift 2 ;;
            --) shift; break ;;
            *) die "sign: unknown argument $1 (orchestrator arguments go after --)" ;;
        esac
    done
    [ -n "$dir" ] && [ -n "$out" ] || die "sign: need --role-dir DIR --sig-dir OUT -- <subcommand> ..."
    [ $# -gt 0 ] || die "sign: need the orchestrator sign subcommand after --"
    check_role_dir "$dir"
    mkdir -p "$out"
    local name
    name="$(role_name "$dir")"
    "$ORCH" "$@" --role-key "$dir/$ROLE_KEY" --sig-out "$out/$name.sig"
}

# A node joining a signer set at epoch > 1 seals only on k roles' signatures over its join ticket:
# the set's epoch descriptor + the node's account + a nonce its enclave issued for this join. On
# the joining node:   perp-dex-orchestrator join-ticket-pending --admin <join socket> > ticket.json
# per role:           gov-roles.sh sign-join-ticket --role-dir <role dir> --sig-dir ./jsigs --request ticket.json
# then:               gov-roles.sh combine --sig-dir ./jsigs
# and on the node:    perp-dex-orchestrator join-ticket-supply --admin <join socket> \
#                       --authority-epoch E --join-nonce N --descriptor-sigs <descriptor_sigs_hex>
cmd_sign_join_ticket() {
    local dir="" out="" req=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --role-dir) dir="$2"; shift 2 ;;
            --sig-dir) out="$2"; shift 2 ;;
            --request) req="$2"; shift 2 ;;
            --) shift; break ;;
            *) die "sign-join-ticket: unknown argument $1" ;;
        esac
    done
    [ -n "$dir" ] && [ -n "$out" ] && [ -f "$req" ] \
        || die "sign-join-ticket: need --role-dir DIR --sig-dir OUT --request FILE"
    cmd_sign --role-dir "$dir" --sig-dir "$out" -- sign-join-ticket --request "$req" "$@"
}

cmd_combine() {
    local out=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --sig-dir) out="$2"; shift 2 ;;
            --) shift; break ;;
            *) die "combine: unknown argument $1" ;;
        esac
    done
    [ -d "$out" ] || die "combine: need --sig-dir OUT"
    local args=() f
    for f in "$out"/*.sig; do
        [ -f "$f" ] || continue
        args+=(--sig-file "$f")
    done
    [ ${#args[@]} -gt 0 ] || die "combine: no role signature files in $out"
    "$ORCH" gov-combine-sigs "${args[@]}" "$@"
}

cmd_sign_roster() {
    local dir="" roster=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --role-dir) dir="$2"; shift 2 ;;
            --roster) roster="$2"; shift 2 ;;
            *) die "sign-roster: unknown argument $1" ;;
        esac
    done
    [ -n "$dir" ] && [ -f "$roster" ] || die "sign-roster: need --role-dir DIR --roster FILE"
    check_role_dir "$dir"
    need ssh-keygen
    local name tmp
    name="$(role_name "$dir")"
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' RETURN
    cp "$roster" "$tmp/roster"
    ssh-keygen -q -Y sign -n "$ROSTER_NS" -f "$dir/$ROLE_KEY" "$tmp/roster" </dev/null >/dev/null
    # check-novalidate: the signature is over exactly these bytes in this namespace.
    ssh-keygen -q -Y check-novalidate -n "$ROSTER_NS" -s "$tmp/roster.sig" < "$roster" >/dev/null \
        || die "sign-roster: the new signature does not check"
    cp "$tmp/roster.sig" "$roster.$name.rolesig"
    chmod 644 "$roster.$name.rolesig"
    echo "$roster.$name.rolesig  ($name, $(pub_hex < "$dir/$ROLE_KEY.pub"))"
}

cmd_combine_roster() {
    local roster=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --roster) roster="$2"; shift 2 ;;
            *) die "combine-roster: unknown argument $1" ;;
        esac
    done
    [ -f "$roster" ] || die "combine-roster: need --roster FILE"
    need ssh-keygen
    local parts=() f
    for f in "$roster".*.rolesig; do
        [ -f "$f" ] || continue
        ssh-keygen -q -Y check-novalidate -n "$ROSTER_NS" -s "$f" < "$roster" >/dev/null \
            || die "$f is not a signature over $roster"
        parts+=("$f")
    done
    [ ${#parts[@]} -gt 0 ] || die "combine-roster: no $roster.*.rolesig files"
    cat "${parts[@]}" > "$roster.sig.tmp"
    mv "$roster.sig.tmp" "$roster.sig"
    chmod 644 "$roster.sig"
    echo "$roster.sig: ${#parts[@]} role signature(s): ${parts[*]##*/}"
    echo "(the orchestrator loads it only if >= the baked threshold of DISTINCT role keys signed)"
}

[ $# -gt 0 ] || { sed -n '2,47p' "$0"; exit 2; }
cmd="$1"; shift
case "$cmd" in
    init) cmd_init "$@" ;;
    pubkeys) cmd_pubkeys "$@" ;;
    bake-snippet) cmd_bake_snippet "$@" ;;
    sign) cmd_sign "$@" ;;
    sign-join-ticket) cmd_sign_join_ticket "$@" ;;
    combine) cmd_combine "$@" ;;
    sign-roster) cmd_sign_roster "$@" ;;
    combine-roster) cmd_combine_roster "$@" ;;
    -h|--help|help) sed -n '2,47p' "$0" ;;
    *) die "unknown command $cmd (try --help)" ;;
esac
