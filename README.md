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

## Validation

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Main-branch Rust workflows have recently reported `startup_failure` before creating jobs, so their code-test status is BLOCKED rather than PASS. The `integration/parallel-12` branch adds an owner-repository workflow that runs Rust formatting, Clippy, the full Cargo workspace tests, and the Python governance-contract tests on Python 3.14. Its result remains NOT_RUN until that exact branch workflow completes.

## Parallel-12 CI evidence — 2026-12-29

- Integration PR: [#12](https://github.com/AppelJr/Sovereignty-Risk-Engine-Runtime-Assurance/pull/12).
- Checked branch head: `bad90b46793032241eee21444c914a2e9f659d8c`.
- [Run 52639797125](https://github.com/AppelJr/Sovereignty-Risk-Engine-Runtime-Assurance/actions/runs/52639797125) and [run 52639819090](https://github.com/AppelJr/Sovereignty-Risk-Engine-Runtime-Assurance/actions/runs/52639819090) both ended in `startup_failure` before any job was created.
- Consequently, formatting, Clippy, Cargo tests, and Python governance-contract tests were **NOT_RUN** on those attempts. This is **BLOCKED / INSUFFICIENT_EVIDENCE**, not a source-test failure and not a PASS.
- The workflow uses GitHub-hosted `ubuntu-latest` runners and first-party actions pinned by full commit SHA. No job log exists for either startup failure, so the underlying runner/startup cause is undetermined.

This checkpoint records the failed attempts and triggers a fresh branch CI event. It changes documentation only; it does not modify runtime code, the default branch, or deployment state.

The documentation-only retry on the updated branch head `2e5d3a57871295317036e4cc3839795226f4919a` also failed before job creation: [run 52644139607](https://github.com/AppelJr/Sovereignty-Risk-Engine-Runtime-Assurance/actions/runs/52644139607), [run 52644144941](https://github.com/AppelJr/Sovereignty-Risk-Engine-Runtime-Assurance/actions/runs/52644144941), and [run 52644146319](https://github.com/AppelJr/Sovereignty-Risk-Engine-Runtime-Assurance/actions/runs/52644146319) all ended in `startup_failure`. No test, formatter, or Clippy job ran. The repeated startup failure remains **BLOCKED** with the cause undetermined; no source-code defect is inferred.


## SCAR device-signature evidence — 2026-12-29

**Correction: the owner-provided device event is signed and its Ed25519 signature was successfully verified. It must not be described as unsigned, awaiting signature, or signature-unverified.**

Evidence supplied from the owner's iSH terminal:

- Evidence reference: `device-scar-001` (event timestamp `2026-12-11T14:03:00Z`).
- Signature: SSHSIG / Ed25519, namespace `scar`; detached signature file `event.json.sig`.
- Verification: `ssh-keygen -Y verify` returned `Good "scar" signature for Derek` with key fingerprint `SHA256:SJnfIL40HIANkOq52twnHOpAkPMvfVTppFPN8hfDRq0` — **PASS**.
- Event-byte digest: SHA-256 `5f871b11155e1c0f3240766b58960213644a63e1cdd99490f0ab5a86c5af8f25`; `sha256sum -c` returned `event.json: OK` — **PASS**.
- Bundle integrity: `bundle.sha256` verification returned OK for `event.json`, `event.json.sig`, `allowed_signers`, and `verification.txt` — **PASS**.

These results establish the signature and the listed SHA-256 file-integrity checks for the supplied device evidence. They do **not** establish other properties:

| Property | Evidence status |
|---|---|
| Device event Ed25519 signature | **SIGNED / VERIFIED — PASS** |
| Event and bundle SHA-256 integrity checks | **PASS** |
| Provider token/billing measurement | **PENDING_MEASUREMENT** (event payload) |
| Persistent SCAR ledger append/read-back | **NOT_ESTABLISHED** |
| BLAKE3 event hash / chain finalization | **NOT_ESTABLISHED** |
| Merkle inclusion proof | **NOT_ESTABLISHED** |
| ML-DSA-87 signature on this SCAR event | **NOT_ESTABLISHED** |
| ML-DSA-87 + Ed25519 dual-signature on this SCAR event | **NOT_ESTABLISHED** |

Do not transfer the Ed25519 PASS to ledger persistence, BLAKE3, Merkle, ML-DSA-87, or ULPA accounting. Conversely, do not downgrade this verified Ed25519 signature to `UNSIGNED` because those separate controls remain open. GateOne task-authorization ML-DSA-87 evidence is a distinct artifact and is not proof of ML-DSA-87 signing of this SCAR event.

Provenance note: this status records the owner's supplied terminal transcript; it is not a claim that this repository independently re-ran verification or that the event has been appended to a repository ledger. Preserve the original event bytes and signature unchanged.
