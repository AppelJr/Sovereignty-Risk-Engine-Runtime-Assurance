# Sovereignty Risk Engine — Runtime Assurance

This Rust workspace contains four existing crates plus the new typed provenance crate:

- `principal`: principal identity, governance-owner identity, capabilities, and network boundary.
- `policy-engine`: the sole authorization decision point.
- `provenance`: source/process/digest metadata, with no signer or permission field.
- `orchestrator`: routes an existing policy decision; it cannot authorize.
- `council`: attributed evaluation evidence only; it cannot authorize or mutate policy.

This repository is offline-first and provider-neutral. It does not hard-code vendor model catalogs.

## Important scope correction

The current Rust workspace does **not** contain a SCAR ledger crate, SQLite migration layer, append-only SQLite storage, or a payload-bound idempotency registry. Those capabilities must not be represented as implemented by this workspace. The README's earlier Python idempotency and SQLite SCAR claims were not supported by the tracked workspace and are removed here.

The workspace also does not implement cryptographic signatures or prove that provenance references are authentic. The new provenance type validates required source/process references and SHA-256-shaped digest fields only. It does not recompute digests, establish ownership, or verify signatures.

## Identity / authorization / provenance separation

The runtime evidence now preserves three independent axes:

1. **Creator identity** — `CreatorId`, who authored or created the task/artifact.
2. **Authorization subject and decision** — `PrincipalId`, the requested capability, and the policy engine's `AuthorizationDecision`.
3. **Provenance** — `ProvenanceRecord`, containing source reference, process reference, artifact digest, and envelope digest.

The governance owner `IdentityId` is a fourth distinct identity role. No field is overloaded as a signer identity. Provenance is evidence metadata only and cannot grant permission. The policy engine evaluates capabilities and audit policy independently of creator attribution and provenance.

## Authority invariants

- Principals cannot grant capabilities.
- The principal crate contains no authorization API.
- The policy engine is the only authorization boundary.
- The policy engine fails closed when auditing is disabled.
- Output generation requires human approval in this baseline.
- The orchestrator maps decisions to routes; it does not create decisions.
- Missing creator or provenance fields are rejected before a dispatch decision is produced.

## Validation

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

A new GitHub Actions workflow runs these checks on pull requests and pushes to main. Its result remains NOT_RUN until the workflow executes on the proposed branch.
