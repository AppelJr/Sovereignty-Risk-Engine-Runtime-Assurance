# Genesis / Gate / Runtime Assurance Boundary

Status: integration boundary record. Risk Engine assessment is implemented; the complete cross-repository GateOne-to-device execution binding remains unverified.

## Responsibilities

1. **Genesis** constructs the canonical `sovereignty.genesis.task-envelope.v3` envelope and proposes routing. Its digest is BLAKE3-512. Genesis does not authorize.
2. **GateOne** authenticates the requester, verifies the BLAKE3-512 envelope and ML-DSA-87 authorization-receipt profile, binds target/scope/policy epoch/approval/expiry/replay state, and issues the sole final task-bound `AuthorizationDecision`.
3. **Sovereignty-AI-Gate** consumes and independently validates the GateOne receipt and applies downstream policy/capability enforcement. It cannot mint, widen, or replace GateOne authority.
4. **Sovereignty Risk Engine** evaluates principal, capability, provenance, audit state, and runtime risk. It returns typed `RiskAssessmentEvidence`; it cannot issue authorization or dispatch.
5. **DevAssist420** coordinates the task and invokes a platform adapter only after GateOne receipt verification and a pre-side-effect recheck.
6. **SCAR** records the authorization, execution, verification, and outcome evidence. It never grants authority.

## Non-negotiable invariants

- Human Owner remains the root decision authority.
- Only GateOne issues the final task-bound authorization decision and receipt.
- A Genesis digest, approval ID, Risk Engine status, owner-approval evidence object, caller-supplied boolean, or route value is not a GateOne authorization receipt.
- `NoRiskFlag` means only that the Risk Engine found no local assessment blocker; it does not mean ALLOW.
- A verified owner ACCEPT/DENY is attributed evidence for GateOne to validate; the Risk Engine cannot turn it into execution permission. The owner-approval signing domain is `SOVEREIGNTY-OWNER-APPROVAL-V2` and binds the exact BLAKE3-512 task digest and target.
- Risk Engine routing is limited to `ContinueToGate`, `Reject`, or `Escalate`. There is no direct dispatch route.
- Missing, stale, mismatched, malformed, replayed, or unverifiable evidence fails closed.
- No adapter may bypass GateOne receipt verification, policy/capability scope checks, or SCAR evidence requirements.

## Cryptographic profile reconciliation

- Genesis v3 uses BLAKE3-512 over canonical UTF-8 JSON with sorted keys and compact separators. The digest and signature fields are excluded from the unsigned digest body.
- GateOne authorization receipts use BLAKE3-512 and ML-DSA-87. The receipt signature is verified against the owner-authorized actor-key registry.
- New GateOne signed SCAR events use BLAKE3-512 event-chain hashes. Historical records without a hash-profile field remain verifiable as legacy SHA3-512 and are never rewritten. The first new BLAKE3 event links to the historical head.
- GateOne SCAR event signatures currently use the configured RootOfTrust signer (Ed25519 in the inspected implementation). ML-DSA-87 SCAR event signing and dual-signing are not implemented and must not be claimed.
- GitSovereign has a separate BLAKE3-512 repository-operation integrity chain; it is not a signature or authorization authority.
- ULPA retains its separate SHA-256 invocation/accounting ledger. That ledger is not the SCAR chain and must not replace or rewrite it.
- RootOfTrust identity fingerprinting and key derivation use SHA3-512 in separate domains; those functions are not the SCAR event-chain hash profile.

## Current implementation boundary

The Rust Risk Engine now emits risk-assessment evidence and has no final authorization status or direct dispatch route. Its owner-approval verifier validates signed owner decision evidence but does not grant execution. GateOne must independently verify the owner approval and issue the final authorization receipt.

The current Rust provenance record validates required references and SHA-256-shaped artifact/envelope digest fields; it does not recompute those digests or verify signatures. Do not confuse those metadata fields with Genesis v3's BLAKE3-512 envelope digest.

## Required end-to-end gate before enabling dispatch

- Real GateOne receipt verification at the DevAssist420/platform-adapter boundary.
- Task ID, task digest, target, capability, policy, expiry, and replay binding.
- Risk Engine assessment bound to the same task digest and target.
- Scope equivalence tests across Genesis, GateOne, Sovereignty-AI-Gate, Risk Engine, and the native platform adapter.
- Persistent GateOne SCAR append, BLAKE3 profile verification, signer verification, and independent restart-time verification.
- ULPA per-invocation accounting correlated to the same task/session without merging its SHA-256 ledger into SCAR.
- CI and adversarial tests passing in all participating repositories.

Until those live bindings and independent verifications pass, runtime dispatch remains BLOCKED. A passing Rust assessment test is not a GateOne authorization or production execution proof.
