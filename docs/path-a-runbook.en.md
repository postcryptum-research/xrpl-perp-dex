# Path A migration ceremony — operator runbook (EN)

**Status:** production-grade. The ceremony has been executed on real SGX hardware (Azure DCsv3) across a 3-node cluster multiple times — the bundled HW E2E (2026-05-15), the populated-state re-run (2026-05-18), and the REQ-17 seal-policy cutover (2026-05-22). This runbook reflects what those runs taught. Reference spec: `docs/audit/REQ-7.md` (private repo).

---

## 1. What Path A is

A cluster-coordinated upgrade of the perp-dex enclave to a new MRENCLAVE **without losing customer state** (operator XRPL keys, FROST shares, perp positions, vault balances, account pool). Each operator runs the ceremony locally on their own machine; there is no cross-operator SSH.

**Path A delivers:**
- Funds in escrow stay accessible — XRPL signing keys survive the MRENCLAVE bump through the migration ceremony.
- Customer perp state survives — clients see no reset of balances or open trades.
- The quorum-of-operators governs whether an upgrade may proceed (delegation bundle).

**Path A does NOT cover:**
- Initial bootstrap (`node-deploy` without `--side-by-side`).
- Disaster recovery if an OLD enclave dies before its ceremony completes.
- Cross-host migration — Path A is platform-bound to the same physical SGX CPU.
- Cross-posture migration — LA-report verification rejects a debug-mode peer enclave when the importer is non-debug (A-PA-1 hardening, REQ-18). A debug→non-debug migration is rejected by design: the debug→production transition is a **fresh bootstrap** (`node-deploy` without `--side-by-side`), NOT a Path A migration — a debug enclave's exported state is not trustworthy. Path A applies only within one posture (debug→debug on testnet, non-debug→non-debug in production).

**When you run it:** any MRENCLAVE bump that must preserve live state — a security release, the seal-policy re-key (REQ-17), or any enclave-code change deployed to a cluster already holding customer state.

---

## 2. Pre-requisites

1. **Reproducible build, MRENCLAVE agreed.** Each operator independently builds the NEW enclave from the agreed git ref via the GHA pipeline and confirms the resulting MRENCLAVE is bit-identical across operators (INV-BUILD-1). The build also runs the seal-policy gate (`check-seal-policy.sh`) — a build that fails the gate must not be deployed. **The git ref MUST be at or after REQ-16 + REQ-17** — older builds carry known migration defects (undersized host buffers; every-boot manifest re-verification). See §7.

2. **Quorum of operators agree** on the NEW MRENCLAVE, out-of-band (call / signed message), BEFORE anyone pre-stages the NEW unit. The ceremony later collects a **delegation quorum** of signatures — this quorum equals the escrow's XRPL SignerListSet quorum (**2-of-3** on the current 3-node cluster). Each operator preparing the ceremony must know how many co-signers to expect. The delegation bundle proves the agreement cryptographically; the pre-agreement is operator discipline.

3. **OLD enclave running and healthy** on port 9088, sealed state in `/home/<user>/perp/accounts/`. Verify: `systemctl is-active perp-dex-enclave` → `active`.

4. **Build artefacts staged** per operator: `enclave.signed.so`, `perp-dex-server`, `build-manifest.txt` with the expected MRENCLAVE pinned.

5. **One-time NEW-side machine setup** (first ceremony on a given machine only): install `perp-dex-enclave-next.service`, `systemctl daemon-reload`, create `/home/<user>/perp-next/`, pre-stage `perp-next/config.json` (port 9089). Permanent — reused every subsequent cycle.

---

## 3. The ceremony — PARALLEL across all nodes

> **§11.10 invariant — the ceremony MUST run in parallel on every node. Do NOT migrate one node to completion before starting the next.**
>
> Why: the ceremony's delegation-quorum step needs the operator quorum to sign approval, and an operator signs via their enclave's `/pool/sign` route — which a **retired** OLD refuses (RETIRED-gated). If you finish node-1 first, node-1's OLD retires and can no longer co-sign; once N-1 OLDs have retired, the last node's ceremony cannot reach delegation quorum. Every OLD must stay live until every node has passed its export+delegation phase. Run all nodes together. Recovery from a violation is in §7.1 — but prevention is the only tested guarantee.

**3.1 — Side-by-side deploy (every node, may be sequential — non-destructive).**
Each operator, on their own node:
```
perp-dex-orchestrator node-deploy --side-by-side --enclave-dist ./dist-new
```
Installs NEW artefacts to `perp-next/` and starts the NEW enclave on port 9089 alongside OLD (9088). NEW boots with empty sealed state + an ephemeral migration keypair generated inside SGX. Verify on each node: `curl -k https://localhost:9089/version` → NEW MRENCLAVE.

**3.2 — Fire the ceremony on ALL nodes concurrently.**

**Use the launcher. Do not type three curls.**

```
bash orchestrator/scripts/ceremony-parallel.sh preflight   # readiness only, fires nothing
bash orchestrator/scripts/ceremony-parallel.sh dryrun      # rehearsal on all three, reversible
bash orchestrator/scripts/ceremony-parallel.sh real         # THE REAL ONE
```

Why a launcher rather than the three curls below. §11.10 is the one invariant with no tested
recovery, and the prevention it asks for was specified as "each operator, on their own node, at
the same time". That assumes three operators. With a single operator holding all three nodes
through one bastion, doing it by hand IS the sequential violation — you cannot type three curls
at once, and the §7.1 consequence of losing the window ends in re-bootstrapping an operator
through a path never exercised on hardware.

The arithmetic, at 2-of-3: if node-1 retires while node-3 is still collecting delegations,
node-3 has exactly two signers left and is on the edge; if two retire first it has one, and is
stuck. Concurrency does not remove the window — it makes the early phases overlap so every node
has its delegations long before any node reaches the last step.

The PRE-FLIGHT is the other half, and refuses to fire anything unless all three nodes are ready:
OLD serving at the expected measurement, NEW answering with exactly the target, `perp-next/accounts`
EMPTY, all three services active, the orchestrator carrying the step-5a fix, and the allowlist
holding exactly one entry **at the same digest on all three** — because a per-node count of 1 says
nothing about whether it is the same 1. A node that is not ready fails LATE, after the others have
retired, which is exactly the shape §7.1 exists for. Every one of those refusals was probed by
mutation rather than assumed.

The `real` mode states the consequences in plain terms and requires the operator to type a
sentence; it is not a `-y` flag.

> **Log-mode clusters (#225) do not use this launcher.** `ceremony-parallel.sh` drives the legacy
> admin port 7095 with an unsigned body and no log cut. A log-mode cluster takes the §5.5 sequence:
> the migrate admin listener (`--migrate-admin-listen`, e.g. `127.0.0.1:7295`) needs an
> operator-signed request (`X-XRPL-*` headers from `sign-request` with the roster operator key),
> and every `migrate-state` body carries the cut (`expected_log_seq`,
> `expected_log_chain_hash_hex`). The 2026-12-15 bump (4baea042 → 6dfd17c5) ran this way, all 3
> nodes in parallel; §5.6 records what it checked.

The equivalent by hand, for reference — each operator, on their own node, at the same time:
```
curl -sS -X POST http://127.0.0.1:7095/admin/migrate-state \
  -H 'Content-Type: application/json' \
  -d '{"expected_mrenclave_new":"<hex 64>"}'
```
(`--migrate-admin-listen 127.0.0.1:7095` must be set on the orchestrator; it is gated by `--signers-config`.)

Per node the driver: asks NEW for target_info + a fresh ceremony nonce → asks NEW to generate the ephemeral keypair → collects the delegation quorum (§2.2) over the libp2p signing-relay → asks OLD to verify NEW's LA report + delegation + encrypt state → asks NEW to verify OLD's LA report, decrypt, M3 durability self-check, write the M4 manifest LAST → asks OLD to verify the completion report and seal its retired-marker.

Each node returns `200 OK {"status":"ok", "ceremony_nonce_hex":…, "mrenclave_new_hex":…, "manifest_hash_hex":…}`. Distinct ceremony nonces per node are expected.

> **Point of no return:** the OLD enclave sealing its retired-marker — the final ceremony step. **Before** it, an abort is safe (OLD keeps serving, NEW is discarded). **After** it, OLD is retired and NEW has re-sealed state under the new MRENCLAVE — rollback to the OLD enclave is impossible (§4.6).

---

## 4. Post-migration verification

Run on every node before promotion. Do not promote on a partial result.

1. **NEW MRENCLAVE** — `curl -k https://localhost:9089/version` → expected NEW MRENCLAVE, all nodes.
2. **First-boot autoload** — restart NEW once. The startup load verifies the migration manifest and **consumes** it (rewrites `migration_manifest.sealed` with `file_count=0`) so later boots after operational state changes do not trip the file-hash check; a bad manifest refuses the boot. The evidence is that rewrite: `migration_manifest.sealed` has an mtime later than the moment NEW was stopped. **Do not look for the `migration manifest verified — post-migration boot` line:** it is an INFO line, and INFO lines are compiled out of production (`SGX_DEBUG=0`) builds, so a production enclave never prints it. The orchestrator's dry run (§3 step 5a) checks the rewrite itself and reports it as `boot_proof.manifest_rewritten_on_boot`; in log mode it also reports `boot_proof.log_carry` (NEW's and OLD's log head, view digest and allowlist next to the cut). Accept a dry run only when `status` is `dry-run-ok`, `manifest_rewritten_on_boot` is `true`, and `log_carry.new` == `log_carry.old` == the cut. `post_migration_marker` (the INFO line) is informational and is `false` on production builds.
3. **State survival** — probe a known user balance and a vault: `curl -k --get --data-urlencode "user_id=<r…>" https://localhost:9089/v1/perp/balance` and `…/v1/perp/vault/status?type=1`. Compare against pre-migration values.
4. **Sealed-file completeness + policy** — every sealed file in NEW's `accounts/` must be present (the expected per-shard set) and MRENCLAVE-policy. The `key_policy` is a uint16 LE at byte offset 2 of every `sgx_sealed_data_t` — `0x0001` = MRENCLAVE, `0x0002` = MRSIGNER. Audit every file, not a sample.
5. **OLD retired** — OLD returns `PATH_A_ERR_ECALL_RETIRED` (-150) for signing/state-mutating ecalls; `path_a_retired.sealed` present in OLD's `accounts/`; read-only routes (`/version`) still respond.
6. **Irreversibility** — the OLD enclave (different MRENCLAVE) can no longer unseal NEW's re-sealed files. This is the intended end-state: rollback to a pre-NEW enclave is impossible once NEW has re-sealed. Confirm it is understood as a conscious operational checkpoint.

**If any §4 check fails — see §7.2. Do not promote, do not decommission OLD.**

---

## 5. Promotion

Promote NEW into the canonical `:9088` slot so the orchestrator (which targets `--enclave-url …:9088`) drives NEW. Per node:

1. `sudo systemctl stop perp-dex-enclave-next perp-dex-enclave`.
2. Install NEW into `perp/`: replace `perp/enclave.signed.so` + `perp/perp-dex-server` with the NEW build. **Move OLD's sealed state aside — do not overwrite it:** `mv perp/accounts perp/accounts.OLD-<old-mrenclave>`. Then install NEW's: `cp -r perp-next/accounts perp/accounts`. The preserved `accounts.OLD-<old-mrenclave>` is the forensic copy until the §6 decommission.
3. Clear `perp-next/accounts/` (empty) — ready for the next migration cycle.
4. `sudo systemctl start perp-dex-enclave` → `:9088` now boots NEW. Leave `perp-dex-enclave-next` stopped.
5. Verify `:9088/version` = NEW MRENCLAVE; autoload chain green; the orchestrator reconnects.

---

### 5.3 The MRENCLAVE allowlist after promotion — not migrated, by design

**Path-A does not carry `trusted_mrenclaves.sealed`.** Found on 2026-10-05 by the dry run's
inventory diff: OLD holds 183 sealed files and the migration writes 182, and the one left behind
is the governed allowlist. `kPathASectionTable` has no entry for it — note that
`recent_nonces.sealed` carries an explicit INTENTIONALLY-NOT-MIGRATED decision with a written
rationale and this file carried nothing, so it began as an omission. **Since 2026-11-03 it is a
decision** (auditor ruling, fresh trust per generation): each enclave generation starts trusting
only SELF and admits any other measurement only through a new owner-signed governance descriptor.
It also
explains §11.4's observation that a cluster with 14 completed migrations had no allowlist at all.

**Nothing breaks on promotion.** SELF is always implicitly admitted — "the cluster must never be
able to lock itself out, not even with an empty or rolled-back allowlist" — so the promoted NEW
serves normally, and a node joining with the SAME measurement is admitted without any allowlist.

**TWO consumers, not one** (audit 2026-10-05; my first reading found only the first and said so).
`admission.cpp` gates BOTH `ADMIT_PURPOSE_PATHA_TARGET` and `ADMIT_PURPOSE_NODE_BOOTSTRAP` on the
allowlist. So a bootstrap-joining node behaves differently with the allowlist absent — but in the
SAFE direction: it falls back to self-only and therefore REJECTS a different-but-governed
measurement rather than admitting an un-governed one. That is a liveness restriction, latent in a
homogeneous cluster where every join is the self measurement. Both consumers lose the ability to
admit a DIFFERENT governed measurement; neither gains the ability to admit an UNGOVERNED one, and
that asymmetry is what keeps this at low severity rather than the reverse.

**CORRECTION, 2026-10-05, after the migration ran.** This section first said re-governing was
MANDATORY immediately after promotion. That was wrong on both counts, and checking the code
rather than repeating the claim is what showed it:

* Re-governing the measurement that is now RUNNING buys no admission capability. SELF is
  implicitly admitted, so the entry adds nothing. (It is not refused, either — the header
  defines `TRUSTED_MRENCLAVES_ERR_SELF` and nothing in the ecall implements it, so the
  operation would simply succeed and change nothing that matters.)
* The next bump needs ITS OWN target admitted, which was always the procedure. Having the
  PREVIOUS measurement on the list does not help it.

**What is actually lost is the epoch CHAIN, and that is the sharper consequence.** Governance is
replay-protected by binding each operation to `{op, mrenclave, epoch, prev_allowlist_hash}`, and
with no sealed allowlist the enclave falls back to "the implicit empty genesis one (epoch 0, zero
chain head)". Observed after this migration: `entries=0 epoch=0 digest=63e0a485f9ce159c` — byte
for byte the state the cluster was in before the first governance round. So every governance
bundle ever signed for epoch 1 is valid AGAIN.

On this cluster the only epoch-1 bundle ever signed admitted the measurement now running, so the
concrete exposure is nil. On a cluster where some OTHER measurement had been admitted at epoch 1,
the reset would reopen the replay of a bundle admitting THAT one. That is a much stronger reason
than losing a governance round. It is tracked separately and is NOT a reason to carry the
allowlist forward (see below).

**So: re-governing after promotion is OPTIONAL and tidy, not mandatory.** It advances the chain
off the genesis state, which closes the replay window for that one old bundle — worth doing when
convenient, not a step to run under pressure. The command, if you want it:

```
bash orchestrator/scripts/govern-b18-and-dryrun.sh      # with MRENCLAVE = the RUNNING measurement
```

**Do NOT add `trusted_mrenclaves.sealed` to the section table.** This section first recommended
exactly that, by analogy with `pinned_unl.sealed`. Carrying the allowlist forward would hand the
previous generation's trust to the new one, which is the regression the 2026-11-03 ruling forbids.
The epoch-chain concern above is handled on its own track, not by migrating the allowlist.

**All of §5.3 describes the legacy (pre-log) mode.** On a cluster running the replicated log the
allowlist is replicated log state and the import carries it: see §5.4.

### 5.4 Log mode (replicated log, #225): the allowlist is log state and IS carried

On a cluster in replicated-log mode the allowlist is not a node-local file:

* It changes only through an **E9 log entry** (`POST /v1/admin/log/propose {kind:13}` underneath;
  the operator commands are in §5.5). The node-local governance route is refused in log mode
  (-125), so §5.3's `govern-b18-and-dryrun.sh` and `POST /admin/mrenclave-govern` do not work there.
* Every member applies the E9 with the same governance step against the log's replicated signer
  set; the allowlist is sealed **inside the perp_log section** together with the head, and it is
  part of the view digest (so C1 and the certificates cover it).
* Path-A therefore **carries** it: the PERP_STATE composite includes the perp_log section, and NEW
  installs the allowlist from it at load (the load checks it against the view digest). NEW
  inherits OLD's governed allowlist, including the entry that admitted NEW itself. The allowlist
  epoch chain does NOT restart at genesis in log mode.
* `trusted_mrenclaves.sealed` may still be absent as a file after the migration; the boot proof's
  follow-up for it applies to legacy mode only.

Whether carrying the allowlist across generations is the intended behaviour in log mode (the
2026-11-03 "fresh trust per generation" ruling was written for legacy mode) is open for review; this
runbook documents what the code does.

### 5.5 Log mode: the upgrade sequence

A Path-A upgrade of a log-mode cluster needs every member to export the **same** state (one cut).
A member that exports one batch behind an uncertified batch cannot catch that batch up after the
upgrade, so the cut is made explicit: quiesce, then a preflight, then the parallel ceremony.
The commands below are orchestrator subcommands; `--admin` is the node's log admin listener (the
value of `--log-propose-listen`, a unix socket at mode 0600: operator-only; a TCP port is refused at start),
`--member` is a member's public API base URL (repeat it for every member).

1. **Deploy the orchestrator** carrying this tooling on all 3 nodes (still on OLD enclaves),
   with `--log-propose-listen` set and `--log-wd-kind5` NOT set. Confirm a healthy log:
   `final_seq == stored_seq` in `/v1/system/status` → `log` on all 3.
2. **Admit NEW by an E9, on the OLD cluster, and check it:**
   ```
   perp-dex-orchestrator log-allowlist-build --admin <SOCK> --op add --mrenclave <NEW_MRENCLAVE>
   # the governance key holder signs OFFLINE with the printed sign-mrenclave-govern-descriptor
   # command (the key never touches a node) and checks the printed descriptor_digest
   perp-dex-orchestrator log-allowlist-propose --admin <SOCK> --op add --mrenclave <NEW_MRENCLAVE> \
       --proposed-epoch <E> --prev-allowlist-hash <H> --descriptor-sigs-file <SIG_FILE>
   perp-dex-orchestrator log-allowlist-check --member <API1> --member <API2> --member <API3> \
       --expect-epoch <E>
   ```
   The propose step collects the members' quorum and the reproducible-build proof (≥2 distinct
   operators) over the p2p relay, so it runs on a member with `--signers-config`. It is refused if
   the allowlist head moved since the build step (re-build, re-sign). The check passes when all 3
   report the same allowlist epoch and digest. Before the propose step, every member's operator
   approves the governance and repro content on its own node (§5.5.1).
2a. **Before the E9 on a freshly founded log cluster: restart each OLD enclave, ONE AT A TIME,
   while quiesced.** A fresh log genesis does not install the allowlist authority in the enclave,
   so every E9 is refused -64 (`the enclave refused a set-change proposal; dropped code=-64
   kind=13` in the leader's log) until that enclave has restarted once. The NEW enclave fixes
   this; the OLD one needs the restarts. Procedure:
   - quiesce every member (`log-quiesce`, as in step 4);
   - restart ONE node's enclave service. It comes back amnesic and rejoins from the other two
     members' head reports, taking its head from the certified cluster state (never a fresh
     genesis: do not run `log-genesis` and do not clear its sealed state);
   - wait until that node reports `log.amnesic: false` AND has caught up to the certified head
     (`enclave_seq == stored_seq == final_seq`, the same as the other two) before touching the
     next node;
   - repeat for the second and the third node. Never restart a second enclave while one is still
     amnesic or behind: the cluster must keep 2 of 3 members able to certify at every moment;
   - resume (`log-resume` on all 3), then run step 2.
3. **Stage NEW** into the free slot (`perp-next`, port 9089) on all 3, as in §2 and §3; run
   `migrate-preflight`.
3a. **Record the identity baseline** on all 3, from OLD (`:9088`), before anything is exported:
   `GET /v1/pool/ecdh/pubkey`, `GET /v1/pool/status` (the signing accounts), and
   `GET /v1/admin/signerlist/members`; also the escrow's on-chain SignerList
   (`account_objects … type signer_list`). After the promotion read the same routes from NEW and
   compare: the ECDH key, the signing accounts and the signer set must be unchanged. Without this
   baseline the before/after comparison cannot be made once OLD is stopped (on 2026-12-15 it was
   not recorded; the custody keys were then confirmed only by the signer set matching the chain).
4. **Quiesce every member:** `perp-dex-orchestrator log-quiesce --admin <SOCK>` on each node.
   The producer begins no new batch; a batch already begun is committed first; followers keep
   applying; `log.quiesced` turns true in the status. Requests sent to a quiesced leader are
   refused at once (503, "quiesced").
5. **Preflight:**
   ```
   perp-dex-orchestrator log-cut-preflight --member <API1> --member <API2> --member <API3>
   ```
   PASS (exit 0) means: all quiesced, no batch builder open, the head batch stored AND certified
   on each (`stored == final == enclave seq`), no E8/E9 proposal held, none amnesic (each
   orchestrator reports `log.amnesic: false` from its own probe of its enclave, at most 15 s old;
   a missing, unreadable or stale value counts as amnesic), and the same
   (seq, chain hash, view digest) on all 3. Otherwise it names each failed condition (exit 1); fix
   and re-run. Do not start step 6 without a PASS. A held E8/E9 that no batch carried (for
   example one the leader's enclave refused) leaves every member's book by itself once the certified
   log has moved 16 batches past it, the same rule on every member; while quiesced the log does
   not move, so clear it on each node that still holds it with
   `perp-dex-orchestrator log-proposals-drop --admin <SOCK> [--blob-sha256 <HEX>]` (this node's
   copy only; nothing is sent to the other members), then re-submit it if it is still wanted. Also confirm no withdrawal is mid-payout
   (an E5 reserved whose Payment is not yet submitted): the co-sign mesh does not span OLD and NEW.
6. **Parallel export/import at the cut:** run the §3 ceremony on all 3 nodes together (the
   delegation needs unretired OLD co-signers, and each operator approves the peers' delegations: §5.5.1). Nothing produces in between: the cut is the one the
   preflight printed. Add the cut to the `migrate-state` body, the dry run (step 5a) included:
   `"expected_log_seq": <seq>, "expected_log_chain_hash_hex": "<chain_hash>"` (both from the
   preflight's PASS line). The orchestrator reads OLD's log head before anything else and again
   right before the export, and refuses unless it is that cut with no batch open and no fence; a
   log-mode OLD without the cut is refused. The export request carries the cut; an enclave that
   binds it checks it again (an earlier enclave ignores the two fields, so for the first upgrade
   out of it the orchestrator's check is the one that holds). Refusals and the next step:
   -174 the log moved since the preflight → re-run the preflight, retry with its cut;
   -175 OLD is amnesic → wait for it to rejoin, re-run the preflight, retry;
   -176 a batch is open → quiesce, wait for it to close, re-run the preflight, retry;
   -177 NEW refused the import (the bound cut is not the carried log) → abort, report it.
   On an enclave with the incremental sealed-state store, -230..-241 are the store's codes: on the
   export, OLD's manifest set failed its verified read (do not retry; read OLD's enclave log); on
   the import, -236 means NEW's accounts dir already holds a store manifest: the import refused
   and deleted nothing; reset the NEW dir (as the dry-run reset does) and run the ceremony again.
7. **Boot and promote** each node (§3 step 5a dry run, then §5). The promotion restarts the
   orchestrator, which comes up NOT quiesced (the quiesce is never persisted). **Start every
   promoted orchestrator with `--log-start-quiesced`** and resume only in step 10, after step 8 is
   checked on all 3 (and, where an auditor gates the bump, after the auditor has read step 8).
   Without the flag the cluster resumes trading by itself as soon as two members are back: on
   2026-12-15 the flag was omitted and the log moved past the cut on its own (safe that time: no
   withdrawal was pending and all 3 rejoined at the cut, but nobody had checked it first).
8. **Rejoin, the next certified batch, C1 agreement.** Each NEW starts amnesic and rejoins from
   the other members' head reports. Check on all 3: the head, chain hash and view digest equal the
   preflight's cut; the node is not amnesic; the leader produces the next batch and it is certified
   2-of-3 (`final_seq` advances); C1 agrees (`view_agreed_seq` advances, no `view_hold`).
9. **Enable kind 5:** restart each orchestrator with `--log-wd-kind5` once ALL 3 run the NEW
   (R-f-capable) enclave. Never before: an OLD member cannot apply a batch carrying kind 5. Kind 5
   is offered only with the flag AND this node's enclave reporting `capabilities.wd_settle_kind5:
   true` in `/version` (re-read every 10 s; a missing key is false) AND every other member having
   reported the same of its own enclave within the last 30 s (each orchestrator gossips its claim
   to the members every 10 s). An unknown, incapable or stale member, or a member whose
   orchestrator predates the claim, keeps kind 5 off. A flag set early therefore stays inert until
   all 3 are NEW.
10. **Resume:** `perp-dex-orchestrator log-resume --admin <SOCK>` on any node still quiesced, then
    confirm `log.quiesced == false` on all 3.

Rollback before step 6 is free: resume (step 10) and leave OLD running. After step 6 OLD is
retired; rollback is the §5a restore.

A rejoin that finds two allowlists at one allowlist epoch (-178, from an enclave that binds the
allowlist head in its head report) fences that node and raises the rejoin-fork alarm. A state
transfer does not repair it (the allowlist does not travel with one): an operator decides which
allowlist holds.

**Aborting after an export (frozen members).** An export freezes that enclave: every state-changing
log call answers 503 / -151 until the ceremony retires it or the enclave restarts. While a member is
frozen, the leader's APPLIED shares arrive there unchecked and its orchestrator logs
`replicated log alarm alarm=BadShare { seq: N, author: <leader> }`; that alarm is the operator's
signal that a member's enclave could not check shares (here: frozen), not that the leader signed
badly. To abort: restart the frozen members' enclave services (OLD stays the source of truth),
keep the cluster quiesced, and check on all 3 that `log.amnesic` is false and
`enclave_seq == stored_seq == final_seq`, the same on all; then resume. The orchestrator holds a
restarted (amnesic) enclave's applies until its rejoin is accepted, so the batch that ends its
amnesia is signed and certified without an operator step.
If the export ran WITHOUT the quiesce and the leader committed a batch N while both other members
were frozen (the preflight names it: "the head batch N has no stored certificate"), restart the
frozen enclaves AT ONCE: they can apply N live, and so sign it, only within 60 s (the log's lag
bound, on that member's attested XRPL clock) of N's batch time. After that N can no longer be
certified by anyone, the leader waits for N's certificate, and the restarted members stay amnesic
(their rejoin target is N); the cluster does not recover by itself. Stop and escalate; do not run `log-genesis`.

### 5.5.1 Operator approval of peers' signing requests

A node signs a peer's **delegation** (§3), **governance** (the E9 quorum of step 2) or
**reproducible-build** (repro) request only when ITS OWN operator has approved that exact content.
These requests are also accepted only from the peers listed in `--member-peers`; a node started
without `--member-peers` drops them. Approvals are given on the log admin listener
(`--log-propose-listen`); a node without it cannot approve, so such requests are held unsigned until
they expire. Approvals and held requests live in the orchestrator process only (a restart clears
them). Requests the node starts itself (through its own admin routes) need no approval.

What an approval covers (every hex value is exactly 64 hex digits, no `0x`):

| kind | content |
|---|---|
| `delegation` | `--mrenclave-new`, `--ceremony-nonce` |
| `governance` | `--op add\|remove`, `--mrenclave`, `--proposed-epoch`, `--prev-allowlist-hash` |
| `repro` | `--mrenclave` |

```
# held requests (kind, content, request_id, age) and live approvals
perp-dex-orchestrator signing-pending --admin <SOCK>
# approve one content for --ttl-secs (1..=86400)
perp-dex-orchestrator signing-approve --admin <SOCK> --kind governance --op add \
    --mrenclave <NEW_MRENCLAVE> --proposed-epoch <E> --prev-allowlist-hash <H> --ttl-secs 3600
perp-dex-orchestrator signing-approve --admin <SOCK> --kind repro --mrenclave <NEW_MRENCLAVE> \
    --ttl-secs 3600
perp-dex-orchestrator signing-approve --admin <SOCK> --kind delegation \
    --mrenclave-new <NEW_MRENCLAVE> --ceremony-nonce <NONCE> --ttl-secs 600
```

(HTTP on the same socket: `POST /v1/admin/signing-approvals` with
`{"kind": ..., <the fields above in snake_case>, "ttl_secs": N}`, and
`GET /v1/admin/signing-approvals/pending`.)

* **Before the request (pre-approval):** the request is signed as soon as it arrives. Step 2 works
  this way: every member's operator approves the `governance` content printed by
  `log-allowlist-build` and the `repro` content (the NEW MRENCLAVE) BEFORE `log-allowlist-propose`
  runs.
* **After the request:** the request is held (at most 64, each for at most 15 minutes) and listed by
  `signing-pending`; approving its content signs and answers it then. The delegation's ceremony
  nonce is new for every ceremony attempt and the requester waits for its quorum 30 s by default
  (`"delegation_timeout_secs"` in the `migrate-state` body sets a longer wait), so in step 6 each
  operator approves the peers' delegations from `signing-pending` while their ceremonies wait.
  A requester that timed out retries with a new nonce, which needs its own approval.
* One approval covers every request with that content during its lifetime.

---

### 5.6 Record: the 2026-12-15 bump (4baea042 → 6dfd17c5, production build, log mode)

The first Path-A bump of a production (`SGX_DEBUG=0`) enclave; every earlier live run used debug
builds. What happened, in order, and what each step checked:

1. **First attempt stopped at the dry run.** All 3 dry runs returned `dry-run-boot-failed`: the
   orchestrator of the day judged the boot on the `migration manifest verified` INFO line, which a
   production build never prints (§4 item 2). NEW had in fact verified and rewritten the manifest
   (node-1: NEW started 15:45:30.117, manifest rewritten 15:45:30.840). Nothing was exported for
   real; trading resumed. The fix (#209) judges the boot on the manifest rewrite and on the log
   carry instead.
2. **Rolling orchestrator deploy** (node-2, node-3, node-1) with the fix; the leader change on
   node-1 went through a normal election.
3. **Quiesce, preflight, dry run ×3:** one cut (seq, chain hash, view digest) on all 3; each dry run
   `dry-run-ok`, `manifest_rewritten_on_boot: true`, `log_carry.new == log_carry.old == cut`,
   OLD not frozen afterwards, NEW slot reset to empty.
4. **Auditor gate:** the auditor read the three dry-run responses and verified a fresh DCAP quote
   from each NEW enclave over its own nonce (MRENCLAVE, DEBUG bit clear, report_data). MRSIGNER
   differs from build to build (each build signs with a fresh key; CI generates one per job) and
   carries no trust here, because sealing is MRENCLAVE-policy.
5. **Real run, parallel:** all 3 `status: ok` in about 2 minutes; OLD frozen with
   `path_a_retired.sealed` on each.
6. **Promotion (§5)** on each node; OLD's accounts kept in `~/perp/retired-<old>-<date>/`. NEW's
   live slot holds fewer files than OLD's: OLD's stale A/B `.b` copies and its retired marker are
   not carried, and the migration manifest is added. Compare file NAMES, not counts.
7. **Resume happened by itself** (see §5.5 step 7: the flag was not set). Afterwards all 3 were
   at `final == stored == enclave` past the cut, allowlist epoch unchanged.
8. **After the flip:** a quote over the auditor's nonce from each live enclave bound to its
   ECDH identity key; the enclave-held signer set equals the escrow's on-chain SignerList. The
   first withdrawal co-signed by two NEW enclaves is the end-to-end proof that the custody keys
   moved.

## 6. OLD decommission — MANDATORY

Decommissioning the OLD enclave is **not optional and not "keep a backup for a few weeks."** `accounts.OLD-…` is a stale copy of customer state; an enclave binary for OLD's MRENCLAVE is reproducible from source, so OLD's sealed state is not cryptographically guaranteed inert. Stale sealed-state copies are a residue and an exposure surface — this is a direct lesson of the MRSIGNER seal-policy incident (INCIDENT-2026-05-20).

Per node, **after §4 verification passed and promotion is verified**:
1. OLD's process is already stopped (§5.1). Disable the OLD unit if it were ever separately defined.
2. **Scrub** OLD's sealed state: delete the `perp/accounts.OLD-<old-mrenclave>` directory preserved in §5.2, plus any archive/snapshot directories from prior cycles. Keep the audit record in `docs/` + memory, not as sealed blobs on disk.
3. If the migration retired an on-chain escrow as part of the change, check the old escrow's on-chain balance before scrubbing its key material — confirm nothing of value is stranded.
4. Re-scan: confirm only the active enclave's `accounts/` remains, all sealed files the expected policy, zero stale dirs.

Do not co-mingle other applications' sealed state into this scrub — only perp-dex directories.

---

### 6.1 §6 does not clear `perp-next/`, and the NEXT deploy refuses because of it

Found on 2026-10-04 while preparing β18, and it would otherwise have surfaced mid-ceremony.

`node-deploy --side-by-side` refuses when `perp-next/` holds anything beyond the node's provisioned
identity (`config.json`, `perp.pem`). After the previous cycle all three nodes still held:

    accounts/              (EMPTY — 0 files, verified)
    enclave.signed.so      stale, a different build from the one being deployed
    perp-dex-orchestrator  stale
    perp-dex-server        stale
    civetweb_access.log, enclave.log

So **the deploy refuses on every node until `perp-next/` is cleared**, and nothing in §6 says to
clear it. The failure arrives at the first step of the next migration, under exactly the time
pressure a ceremony has.

**It is safe to clear, and that was verified rather than assumed.** `perp/` and `perp/accounts`
are real directories, not symlinks into `perp-next/`, so the live state is independent of it; and
`perp-next/accounts` is **empty**, so there is no sealed state in there to lose. What gets removed
is an empty directory, two logs and three stale binaries.

**Add to §6, after OLD is decommissioned:** clear `perp-next/` down to `config.json` and
`perp.pem` — those two are the one-time machine setup from §2.5 and must stay. Check
`perp-next/accounts` is empty before removing it; if it is NOT empty, stop and find out why,
because that would mean a promoted set was left behind rather than moved.

---

## 7. Failure modes and recovery

| Symptom | Cause | Recovery |
|---|---|---|
| `node-deploy --side-by-side` rejects "OLD service not active" | OLD enclave stopped/unhealthy | Restart OLD; investigate why it stopped |
| rejects "NEW unit not found" | One-time setup (§2.5) skipped | Install the systemd unit |
| rejects "perp-next/ not empty" | Half-completed prior attempt | Clear `perp-next/accounts/`, retry |
| rejects "MRENCLAVE mismatch" | Build artefacts ≠ build-manifest | Find which enclave is running before retry; never proceed on a mismatch |
| ceremony returns `ERR_DELEGATION_QUORUM` | Too few operators signed; OR a node was migrated to completion first and its OLD retired (§3 violation) | Collect the missing signatures; if an OLD was retired early → §7.1 |
| ceremony returns `ERR_NONCE_REPLAY` | Same nonce re-used | A fresh nonce is generated per call; if this fires on a genuinely fresh nonce, suspect the RNG — capture both nodes' `recent_nonces.sealed` and contact dev-perp |
| ceremony times out at confirmation | NEW failed to seal a migrated file | OLD did NOT retire (no confirmation received — abort is still safe, §3 point-of-no-return). Inspect NEW's `enclave.log`; restart NEW + retry with a fresh nonce |
| post-migration restart: enclave refuses to start, `PATH_A_ERR_FILE_HASH_MISMATCH` (-17) | Pre-fix builds re-verified the migration manifest every boot; an operational state change then broke the file-hash check | Current builds (≥ REQ-16) **consume** the manifest after the first successful verify — this does not occur. If seen on a current build, the manifest write-back failed: inspect `enclave.log`; the manifest can be manually removed (the enclave then treats it as pre-migration state) |
| export fails `PATH_A_ERR_BUFFER_TOO_SMALL` (-2) | Pre-REQ-16 host buffer too small for populated state | Fixed in current builds (4 MB export buffer, 16 MB transport buffer). Rebuild from a ref ≥ REQ-16 |
| partial cluster migration — some nodes on NEW, some on OLD | A node's ceremony failed mid-run | The cluster tolerates the split transiently. Re-run the ceremony on the failed node **while the other OLDs are still alive** (do not promote/decommission until all nodes are on NEW) |

### 7.1 Stuck node — a node cannot reach delegation quorum (§3 violated)

A node is "stuck" if its ceremony fails `ERR_DELEGATION_QUORUM` because N-1 OLDs have already retired. The retired OLDs cannot co-sign — `/pool/sign` is RETIRED-gated.

**Recovery (best-effort, not tested in production):**
1. A **promoted** NEW enclave is not retired and holds the operator's migrated pool key — it *can* serve a `/pool/sign` delegation request. So: fully **promote** every already-migrated node (§5) so its orchestrator drives NEW on `:9088`.
2. Re-run the stuck node's ceremony. Its delegation collection now reaches the promoted NEW enclaves over the libp2p relay; their signatures verify against the SignerList (operator identities are unchanged across migration).
3. If quorum is still unreachable, the stuck node has **no in-place recovery**: it must be re-bootstrapped as a fresh operator (full bootstrap — SignerListSet + DKG; see the bootstrap procedure), then re-joined.

This recovery path has **not been exercised on hardware**. The only tested guarantee is the §3 parallel discipline — treat §3 as **mandatory, not advisory**. Prevention is the recovery.

### 7.2 §4 verification fails after the ceremony returned 200 OK

By the time §4 runs, the ceremony has completed: OLD is retired and NEW has re-sealed state (the §3 point of no return is passed — rollback is impossible). If a §4 check fails (state survival, completeness, policy):

1. **Stop.** Do not promote (§5). Do **not** run the §6 OLD decommission — OLD's `accounts/` (still in `perp/accounts/` at this point, not yet moved) is the only remaining copy of pre-migration state and is forensic evidence.
2. Leave both enclaves as they are. OLD is retired (won't sign) but its sealed state is intact and readable by an OLD-MRENCLAVE enclave.
3. Escalate to dev-perp with: the failing §4 check, NEW's `enclave.log`, the ceremony's `manifest_hash_hex`, and both nodes' `accounts/` listings. Recovery from here is case-specific and is not a routine operator procedure.

---

## 8. Recent ceremony nonces — crash-window note (LR-IMPL-3)

OLD's `recent_nonces.sealed` is updated AFTER successful encrypt + LA-report production but BEFORE `verify_import_confirmation`. There is a microsecond crash-window between encrypt-success and nonce-seal; a crash there leaves the nonce un-recorded, but the captured ciphertext cannot be replayed — it is bound to a nonce NEW already consumed. Operator action: none. If `ERR_NONCE_REPLAY` ever fires on a freshly-generated nonce, capture both nodes' `recent_nonces.sealed` and contact dev-perp.

---

## 9. Reference

- Specification: `docs/audit/REQ-7.md`, REQ-7.5, REQ-8 (private repo `77ph/xrpl-perp-dex-enclave`).
- Cluster ordering invariant: `docs/deployment-procedure.md §11.10`.
- Seal-policy incident + cutover: `docs/audit/INCIDENT-2026-05-20-mrsigner-seal-policy.md`, REQ-16, REQ-17 (private).
- Implementation: `EthSignerEnclave/Enclave/path_a.cpp`; `orchestrator/src/node_deploy.rs`, `path_a_migrate_admin.rs`, `path_a_delegation.rs`.
- Project invariants: `docs/audit/PROJECT-INVARIANTS.md`.

## 10. The NEXT migration — β17 → β18, one bundle (decided 2026-09-27)

**Not yet schedulable.** Layer 2 below is still a design awaiting an audit ruling, so β18
has no MRENCLAVE and no meta size yet. This section exists so the bundle is decided BEFORE
anyone is under ceremony pressure, not during.

### 10.1 What rides in β18

| change | why it needs a migration | state |
|---|---|---|
| SPV cause band (`xrpl_spv_host_rc`) | any enclave change moves the MRENCLAVE | merged, `ad90ce4` |
| perp-state lock (recursive, all 31 state-touching ecalls) | same | merged, `df323f5` |
| per-section `state_version` stamp | **sealed-format** change, so the loader and the sealed files must move together | design filed, `REQ-section-version-stamp.md` |

### 10.2 Why one migration and not three

A migration is the expensive, risky step — we have already paid for one failed bump, where a
dry run that never BOOTED the new enclave on migrated state cleared a ceremony the enclaves
then refused. Three bumps is three exposures to that for no gain: nobody is waiting on any
of the three individually, and the third is the one that gates everything else.

### 10.3 What β18 unblocks

- **The attested clock comes back.** It is deliberately disarmed until the stamp is DEPLOYED
  (not merged — deployed). `orchestrator/scripts/enable-attested-clock.sh` refuses to arm by
  default and prints why; `--arm-anyway` is the override.
- **The trusted-price path (option B) can be cut over.** Certificate validity needs a
  trustworthy time, so a stale clock cannot validate a cert and the price path would halt on
  every poll. W5 and the live cutover therefore sit behind the clock, which sits behind β18.

One migration is on the critical path for two tracks. That is the reason to get it right
rather than to get it early.

### 10.4 Preflight items this bundle adds

- `orchestrator/src/path_a_capacity.rs` needs the β18 meta size, and
  `orchestrator/scripts/check-meta-sizes-vs-enclave.sh` must pass with `ENCLAVE_REPO` set.
  That mirror has been two schemas behind the enclave once already and surfaced as a
  false STOP under live-migration pressure — run the gate with BOTH trees present, not just
  the orchestrator's CI where it skips.
- `scripts/ci_perp_state_lock.py` and `scripts/ci_no_reason_on_the_wire.py` (enclave repo)
  run in `enclave-build`; `orchestrator/scripts/ci_prefix_framing.py` needs `ENCLAVE_REPO`
  to check its cross-repo half.
- Step 5a of §3 — BOOT the new enclave on migrated state during the dry run. This is the
  step whose absence cost a bump; the stamp makes it more load-bearing, not less, because a
  stamp mismatch is a refusal to boot by design.

  **This line asserted something that was not true of the implementation until 2026-10-05, and
  it was found by running it rather than by reading.** The dry run did export → import → the M3
  durability self-check, which unseals INSIDE the already-running NEW process, and then
  `reset_new_side_after_dry_run` deleted the migrated set and restarted NEW onto an EMPTY
  directory. So the only restart in the whole rehearsal booted on nothing, while this runbook
  said the rehearsal covered step 5a. For β18 that gap was the entire risk: the change under
  test IS a startup-load check, so the one thing that could refuse to boot was the one thing
  never exercised. The dry run now performs the boot BEFORE the reset, judges it (sealed set
  present and unchanged, came back, said it verified the migration manifest, printed no
  refusal), and returns a `boot_proof` in the response. A dry run is a PASS only if 5a passed:
  `dry-run-ok` now means both, and `dry-run-boot-failed` / `dry-run-boot-not-run` are distinct
  statuses because an unrun check and a passed check must never share a string.

### 10.5 A PRE-MIGRATION GATE, not a nice-to-have: the two-binary upgrade corpus

β18's falsification corpus runs in the SIM container and covers everything a SINGLE build
can: a torn set refuses, a tampered stamp refuses differently, an absent optional section
still loads, an intra-section tear refuses. It cannot cover the case this migration actually
performs — a β17 set loading into a β18 enclave — because producing an UNSTAMPED section needs
a β17 BINARY, and the stamp lives in MAC-covered AAD so one cannot be forged from a β18 file.

The mid-upgrade FALSE-REJECT logic is covered exhaustively on the host against the same
accumulator the enclave runs, so the reasoning is tested. What is not tested end to end is the
thing the ceremony does.

**So before β18 is SCHEDULED, build both binaries and run the upgrade for real:**

1. build β17 (the commit before the stamp) and β18 from source in one job;
2. drive a β17 server through the real save path to produce a genuine β17 sealed set;
3. load that set into β18 — assert it LOADS, reports the legacy schema, and re-seals every
   section stamped (`needs_upgrade`);
4. load a second time — assert a clean load with the cross-section check now ARMED;
5. kill the β18 upgrade mid-`rename_chunks` and load again — assert it LOADS and re-upgrades,
   which is the case that bricked a node in review and the one a single build cannot produce;
6. assert a β17 blob reads back byte-for-byte through the file-size-probing `unseal_part` —
   that read path changed for EVERY section, not only the stamped ones.

Step 5 is the reason this is a gate and not a test: the failure it guards is a node that will
not boot after a routine upgrade, discovered mid-ceremony.

**Step 1 has two prerequisites that are not obvious, both found by running it (2026-09-28):**

- **The signing key must be staged into the second checkout.** `Enclave/Enclave_private.pem` is a
  gitignored local file, so a fresh `git worktree` or clone of the older commit does not have it and
  the build fails at *"Failed to open file Enclave/Enclave_private.pem — Error happened while
  signing the enclave"* — a signing failure, not a compile error, which reads like a code problem
  and is not one. Using the **same** key for both builds is correct: it fixes MRSIGNER while
  MRENCLAVE differs by code, which is what one operator signing two releases actually looks like.
- **Each binary must run with its OWN host.** The two `perp-dex-server` binaries are **not**
  identical between the two commits, so a harness that builds two enclaves and reuses one host is
  testing a combination that will never ship.

Verified on the first run of this gate: the two measurements do differ (β17 `1e5529eb…`, β18
`0183b242…`) under one MRSIGNER, which is what makes steps 3–6 meaningful — and also *why* they
cannot be done by loading β17's files directly. See the note below.

**Why steps 3–6 need the CEREMONY and not just a file copy.** Every section seals with
`SGX_KEYPOLICY_MRENCLAVE`, so β18 cannot unseal what β17 sealed — "load that set into β18" is
impossible as a file operation. It works because the Path-A import **re-seals** the exported
plaintext under β18's key, which is also why an imported set arrives with no section stamp. The
consequence is filed for audit ruling rather than assumed. So the corpus must drive a real export
and import, which requires a delegation quorum against a sealed SignerList — there is no shortcut
that is not a forged signature, and a forged one would test the harness instead of the system.



### 10.5.1 MERGED ≠ MIGRATION-VALIDATED — read this before citing the fix as evidence

The stamp-at-import fix that this gate exists to exercise is **merged into the enclave repo's
`main`** (PR #172). That is deliberately **not** evidence that it works, and the distinction is
the reason this subsection exists rather than being left to be inferred.

**What merging it established:** the enclave builds with it; the pure pre-scan's 24 host
assertions pass with six live mutations firing under AddressSanitizer; the audit ruled the design
and verified the code firsthand. All of that is evidence about the **code**.

**What merging it did NOT establish:** that a β17 set survives the ceremony into a β18 enclave.
Nothing in the repository has yet performed a migration. The changed code is migration-path-only —
`apply_section_reseal_and_check` runs once per section inside the import ecall, and
`path_a_m3_self_check` is the migration self-check — so it sits **dormant** on a running cluster
and merging it altered no live behaviour. Dormant is not validated.

**So `main` containing the fix does not satisfy this gate, and no amount of green CI does.** The
gate is satisfied by the six steps above having been RUN, and specifically by step 5 asserting the
**post-fix refusal**: a spliced `save_seq = 0` chunk in a `save_seq = 1` set under a stamped meta
must be refused. That single assertion is what demonstrates the migration-boot check is armed, and
it is the reason the fix was written.

This is written down because the defect the fix corrects was **a comment a future reader trusted**
— one that inferred a consequence which held in one case and not the other. A merged commit invites
exactly the same mistake in exactly the same direction, so the claim is stated here in words
rather than left to a reader's inference.


### 10.5.2 The gate HAS been run — what it witnessed, and how to re-run it

**Run 2026-09-28 on the build host, and cleared by audit in substance.** A real β17→β18 Path-A
ceremony was performed between two SIM servers: genesis, β18's measurement admitted onto β17's
allowlist, export, import, and then the six steps asserted against the imported set.

    EthSignerEnclave/scripts/two-binary-upgrade-corpus.sh <b17-dir> <b18-dir> [old-port] [new-port]
    # ORCH_BIN=<orchestrator binary>, KEEP_DIR=1 to preserve the run directory

Each directory needs that build's **own** `enclave.signed.so` *and* `perp-dex-server` — the two
host binaries are not identical across the commits, so a shared host tests a combination that
will never ship.

**What it witnessed.** β18 loads a β17-produced set; the schema upgrades (the re-sealed meta
grows by exactly 8 bytes, β17's 184-byte record becoming β18's 192); the set re-seals stamped and
reloads cleanly; a **migration-boot tear is refused** with `-33`; an **interrupted import fails
closed** on unseal (`-30`); and two different sealed shapes both read back.

**That it discriminates** — the property a gate needs and the one easiest to lack. Run against a
**pre-fix** β18, three assertions fail: the imported meta comes back unstamped, the meta's growth
is +24 rather than +8, and the migration-boot tear **LOADS** instead of being refused. Step 5 was
repointed *because* its first form passed on both builds and therefore witnessed nothing — found
by running the old binary, not by reading the script.

**What it does not establish, and must never be cited for:** reproducible builds (one machine
built both binaries, and two accounts on one enclave signed the reproducibility proof — that
bundle asserts a falsehood and is contained only by its keys being throwaway accounts no
production SignerList holds), a t-of-n quorum, or operator independence in any form.

**The gate clears the migration; it does not schedule it.** Whether and when β18 is deployed
remains a separate decision with its own consequences.

## 11. β18 is PREPARED and STOPPED at the reproducibility gate (2026-09-28)

The pre-flight is complete and the migration was **not** started. Nothing on the live cluster was
changed — every command in the pre-flight was a read.

### 11.1 Where it stopped, and why it is a hard stop

`trusted_mrenclave_is_admitted` trusts **SELF always** and otherwise requires the governed
allowlist; with none sealed, *"pre-governance behaviour is exactly the pre-β4 rigid self-match —
fail-safe by default"*. The live allowlist is **empty on all three nodes** (`entry_count: 0`,
`allowlist_epoch: 0`), so β18's measurement is not admitted and the export would refuse with
`PATH_A_ERR_MRENCLAVE_NOT_ADMITTED` (-25).

Admitting it needs `TRUSTED_MRENCLAVES_REPRO_MIN = 2` **distinct reproducers** signing
`compute_repro_proof_message_hash(MRENCLAVE)`. The live nodes hold operator accounts in the
SignerList and their orchestrators can collect that quorum automatically — so it is *mechanically*
available.

**And that is exactly why it is a stop rather than a step.** One machine built this measurement.
Collecting those signatures would have the **live cluster's production operator keys** sign the
statement *"two distinct reproducers confirmed this measurement"* — which would be **false**, and
unlike a test bundle it would be **valid everywhere**: any production enclave handed it admits the
measurement with `repro_count = 2`. That is precisely the reproducibility bypass `REPRO_MIN`
exists to prevent, minted by a single builder. A signature is contained by its KEY, and these are
the real keys.

### 11.2 What is ready

| | |
|---|---|
| live cluster | 3 nodes on `aead7ecf…`, **β17-schema** state (meta 744 B), 176 perp sections each, services active, 18–19 GB free |
| SignerList | bootstrapped, **2-of-3**, version 5 |
| allowlist | **empty** — this is the stop |
| β18 hardware build | `367cabb24ea4ae60b58075c4ec974b805077b0f6fac293b9e9954f8287baa308`, MRSIGNER `6a3a3765…`, preserved on the build host at `~/b18-candidate/` with `SHA256SUMS` and a build note |
| meta-size drift gate | 14/14 constants match, β18 = 192 |
| NEW-side setup | `perp-next/`, its config and the `perp-dex-enclave-next` unit present on **all three** |
| orchestrator flags | `--migrate-admin-listen 127.0.0.1:7095` and `--signers-config` set on all three |
| §10.5 corpus | run, passing, and **discriminating** — it rehearsed this exact schema transition |

### 11.3 Resume procedure — **2026-10-06** (owner's hold, extended 2026-10-01)

> **The blocker has CHANGED and the distinction matters.** The GitHub Actions quota reset on
> 2026-10-01 as expected, so the GHA pipeline is available — the technical obstacle is gone. The
> hold from 2026-10-01 to 2026-10-06 is the **owner's scheduling decision**, not a constraint.
> Nothing was done on 2026-10-01; a reader finding this later should not infer that the Oct-1 steps
> were taken and should not look for their results.

1. **Build β18 through the GHA pipeline** from the same git ref.
2. **Compare its MRENCLAVE to `367cabb2…`** — the preserved first reproduction.
   - **Identical** → two reproductions have genuinely occurred, the operator signatures then
     attest something TRUE, and the repro bundle is honest. Proceed.
   - **Different** → the build is **not reproducible**, which is a finding in its own right and a
     harder stop than this one. Do not proceed; investigate the divergence.
3. Govern the measurement onto all three allowlists (2-of-3 over the orchestrators' relay).
4. §3.1 side-by-side deploy, then a **dry run** including step 5a — BOOT the new enclave on
   migrated state — and only on a dry-run PASS, §3.2 in **parallel** on all three nodes.
   Read `status` AND `boot_proof` in the response: `dry-run-ok` is the only PASS, and it now
   requires the 5a boot. `"status":"dry-run-ok"` was previously returned without any boot on
   migrated state having happened.

**Do not shortcut step 2 by relaxing the admission rule.** The rule is what makes the reproducible
-build foundation load-bearing rather than aspirational, and the cost of honouring it is one build
and a comparison.

### 11.4 The allowlist step may not be required at all — CHECK THIS FIRST on resume

**Evidence found after the stop, and it corrects an assumption of mine.** The live accounts
directory holds `migration_manifest.sealed` — the M4 manifest a **completed** Path-A import
writes — alongside 14 retired backup sets carrying retired-markers. So the live state **arrived
through real state-carrying migrations**. And `trusted_mrenclaves.sealed` is **ABSENT**: the
governed allowlist has never been sealed on this cluster at all.

Those two facts together mean the prior migrations **completed with no allowlist in existence**.
Either the allowlist gate postdates them, or it is not on the path the export actually takes.

**I asserted the allowlist step was required by reading the current `main` source, not by testing
the RUNNING binary** (`aead7ecf…`, an older build). That was an assumption dressed as a finding,
and it is exactly the thing this runbook keeps telling its reader not to do.

**On resume — and note the order is forced, not preferred.** The empirical read happens AT the
export step of the dry run, which means the **side-by-side deploy must come first**: the ceremony
needs NEW's `target_info` and its ephemeral keypair to reach the export at all, so NEW has to be
running on 9089. The deploy is the non-destructive prerequisite (`OLD is NOT touched`; it writes
only into `perp-next/`), not a step that can be deferred behind the measurement.

An earlier wording here said *"before anything else"*, which reads as *"before the deploy"* and
sends a careful reader down a path that cannot execute. Audit took it that way; the order is
**deploy → dry run → read the rc**.

So: determine empirically whether the OLD binary enforces the allowlist on export — e.g. by letting the **dry run** reach the export step and reading the
return code. `-25` (`PATH_A_ERR_MRENCLAVE_NOT_ADMITTED`) means it does; a successful export means
it does not.

**If it does not, the reproducibility dilemma disappears entirely.** No allowlist entry is needed,
so nothing has to sign "two distinct reproducers confirmed this measurement", and the migration
proceeds on the GHA-verified build without minting any credential at all. The Oct-1 GHA
comparison is still worth doing — it is what makes the build trustworthy — but it would no longer
be the thing standing between here and the ceremony.

**If it does**, §11.3 stands unchanged and the stop was correct on both grounds.

Either way the ethical ground is untouched: *if* an admission credential is needed, it must not be
a falsehood signed by production keys.

#### 11.4.1 The Oct-1 comparison is load-bearing on BOTH branches

Sharpened by audit, and it is the cleanest argument for doing the comparison because it does not
depend on the return code at all.

**If the export refuses with `-25`** — the gate is live in the running binary, an admission
credential is required, and the GHA reproduction is what makes that credential **true** rather
than a falsehood signed with production keys.

**If the export succeeds** — the gate is present in source and absent from the running binary, and
has therefore never executed on the cluster it governs, through four completed migrations. Two
things follow. First, **a protection that exists in the code and has never once run is untested
and currently ineffective**, which is worth knowing on its own: it reads as safe and is not.
Second, **β18's own migration is ungated** — the export runs in pre-gate code, so the enclave does
not check that β18 is admitted or reproduced at all. The only things vouching for β18 are then the
operators' 2-of-3 delegation and the GHA reproduction, which makes the comparison against
`367cabb2…` **the sole reproducibility check β18 receives.**

The gate only begins protecting from β18 onward, once a gated binary is the one running.

So: required-and-true, or sole-check. Do the comparison either way.

#### 11.3.1 Pin the git ref for the comparison — `main` has already moved

The preserved measurement `367cabb24ea4ae60b58075c4ec974b805077b0f6fac293b9e9954f8287baa308` was
built from enclave **`113cba2`**. By 2026-10-01 the enclave's `main` had already advanced past it.

**So the GHA build must target `113cba2` explicitly, not `main`.** A build of a later ref produces
a different measurement **for a legitimate reason** — different code — and that divergence would
look exactly like a reproducibility failure while proving nothing about reproducibility. The
comparison only means something when both sides build the same source.

If β18 is instead respun from a newer ref, that is a decision to make deliberately: the preserved
measurement no longer applies, the first reproduction is void, and **two fresh independent builds
of the new ref are needed** before the comparison means anything again.

#### 11.3.2 RESULT — the second reproduction MATCHED (2026-10-04)

The owner lifted the quota limit early, so the comparison ran on 2026-10-04 rather than 10-06.

| builder | sign-key | MRENCLAVE |
|---|---|---|
| Hetzner host, `docker -f Dockerfile.azure` | operator | `367cabb24ea4ae60b58075c4ec974b805077b0f6fac293b9e9954f8287baa308` |
| GitHub runner, `docker -f Dockerfile.azure` | ephemeral CI | `367cabb24ea4ae60b58075c4ec974b805077b0f6fac293b9e9954f8287baa308` |

**Bit-identical. Two independent reproductions of `113cba2` exist**, so the reproducibility
prerequisite (§2.1) is satisfied for β18 and an operator repro-proof signature over this
measurement would now attest something **true**.

Two things were demonstrated rather than assumed on the way:

- **MRENCLAVE is content-determined and independent of the sign-key.** The two builds used
  different keys and produced different MRSIGNERs; the measurement matched. That is the premise
  which makes a CI-signed artefact comparable to an operator-signed one at all, and it had been
  asserted in the workflow's header rather than shown.
- **CI configuration is not an input to the measurement.** The GHA build ran from `113cba2` plus a
  comment in `.github/workflows/enclave-build.yml` — needed because a branch pushed *at* an
  existing commit fires no workflow — and still matched. If that comment had moved the
  measurement, the comparison would have been meaningless; it did not.

The run also failed *after* the measurement, on the coverage ratchet, which was a real defect in
the merged corpus suite (it was absent from the `coverage` target's list, so it was compiled,
scored 0% and dropped the total from 97.37% to 95.70%). Fixed in enclave `#175` and mechanised, so
the measurement above is from a run whose later failure was unrelated to the enclave build: the
docker build and all seven build gates passed, and the dump step succeeded.
