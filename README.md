[![Rust](https://github.com/AppelJr/Sovereignty-Risk-Engine-Runtime-Assurance/actions/workflows/rust.yml/badge.svg)](https://github.com/AppelJr/Sovereignty-Risk-Engine-Runtime-Assurance/actions/workflows/rust.yml) 
# Sovereignty Risk Engine — Runtime Assurance

This Rust workspace contains four existing crates plus the new typed provenance crate:

- `principal`: principal identity, governance-owner identity, capabilities, and network boundary.
- `policy-engine`: typed runtime risk/policy assessment only; it cannot issue the final authorization decision.
- `provenance`: source/process/digest metadata, with no signer or permission field.
- `orchestrator`: routes assessment evidence to GateOne (`ContinueToGate`, `Reject`, or `Escalate`); it cannot authorize or dispatch execution.
- `council`: attributed evaluation evidence only; it cannot authorize or mutate policy.

This repository is offline-first and provider-neutral. It does not hard-code vendor model catalogs.

## Important scope correction

The current Rust workspace does **not** contain a SCAR ledger crate, SQLite migration layer, append-only SQLite storage, or a payload-bound idempotency registry. It does not independently verify GateOne receipts. Its Genesis owner-approval adapter may run as a pre-gate evidence check and routes onward to GateOne; downstream execution consumers must still verify the GateOne receipt. Those capabilities must not be represented as implemented by this workspace. The README's earlier Python idempotency and SQLite SCAR claims were not supported by the tracked workspace and are removed here.

The workspace also does not implement cryptographic signatures or prove that provenance references are authentic. The new provenance type validates required source/process references and SHA-256-shaped artifact/envelope digest fields only. The task-bound request digest is the exact 64-byte BLAKE3-512 digest passed through unchanged from Genesis v3; the Risk Engine does not reserialize or recompute the envelope. The Genesis target is also passed unchanged into the assessment and owner-approval binding. It does not recompute digests, establish ownership, or verify signatures.

## Identity / authorization / provenance separation

The runtime evidence now preserves three independent axes:

1. **Creator identity** — `CreatorId`, who authored or created the task/artifact.
2. **Authorization subject and risk assessment** — `PrincipalId`, the requested capability, and the Risk Engine's `RiskAssessmentStatus`. This is assessment evidence, not a grant.
3. **Provenance** — `ProvenanceRecord`, containing source reference, process reference, artifact digest, and envelope digest.

The governance owner `IdentityId` is a fourth distinct identity role. No field is overloaded as a signer identity. Provenance is evidence metadata only and cannot grant permission. The policy engine evaluates capabilities and audit policy independently of creator attribution and provenance.

## Authority invariants

- Principals cannot grant capabilities.
- The principal crate contains no authorization API.
- GateOne is the sole final task-bound authorization boundary and receipt issuer.
- The Risk Engine emits `RiskAssessmentEvidence` only; `NoRiskFlag` is not authorization.
- A verified owner ACCEPT/DENY is attached as evidence; it does not grant execution.
- The orchestrator can continue only to GateOne. It has no `Dispatch` route.
- The policy engine fails closed when auditing is disabled.
- Output generation is marked as requiring signed owner-decision evidence; GateOne independently validates that evidence and still issues the final authorization.
- The orchestrator maps risk assessments to GateOne handoff, rejection, or escalation; it never dispatches tools.
- Missing creator or provenance fields are rejected before a dispatch decision is produced.

## Dashboard runtime

The standalone HTML5 dashboard lives at `dashboard/index.html`. It is a read-only local projection client; its GET-only API contract is documented in `dashboard/API-CONTRACT-v1.md`. It does not replace or implement backend services. Until the backend exposes the documented projection endpoint, the dashboard correctly reports the source as missing.

## Validation

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

A new GitHub Actions workflow runs these checks on pull requests and pushes to main. Its result remains NOT_RUN until the workflow executes on the proposed branch.
