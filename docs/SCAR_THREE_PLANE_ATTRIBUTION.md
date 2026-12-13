# SCAR Three-Plane Attribution Contract

**Contract version:** 1.2.0  
**Status:** Required for every new SCAR append.

## Non-collapse invariant

Every new SCAR event carries three independently represented attribution planes:

1. **Identity** — the role-specific principal and signing key that created the evidence.
2. **Authorization** — the authority, policy decision, operation, scope, and (when applicable) lease that permitted or denied the operation.
3. **Provenance** — the source artifact and the process/version/environment that produced the evidence.

They are separate claims, separate objects, and separate signature domains. A creator signature does not grant permission. An authorization signature does not prove who created the evidence. Provenance does not grant authority.

## Required event shape

- `identity.creator_id` and `authorization.authority_id` are distinct role identities.
- Creator and authorization proofs use distinct key identities and distinct signatures.
- The creator proof purpose is exactly `EVIDENCE_CREATION`.
- The authorization proof purpose is exactly `AUTHORIZATION_DECISION`.
- The authorization object records decision ID, policy ID/version, operation, scope, outcome, and optional lease ID.
- Provenance records source ID/type/version, process ID/version, input/output/environment digests, and run ID.
- Flat `signer` and `signer_id` fields are rejected. No field may stand in for all three planes.

If one human or service performs more than one role, it must be represented by distinct role identities and independently provisioned signing keys. The implementation does not infer one role from another.

## Verification boundary

The Python SQLite SCAR store performs structural validation before append. It does **not** claim to verify cryptographic signatures or trust roots. The Rust `evidence-contract` crate exposes a required `SignatureVerifier` interface and calls it separately for the creator and authorization messages. A production integration must supply a verifier backed by trusted key provisioning, rotation, and revocation policy. There is no permissive default verifier.

Both signed messages are domain-separated and length-prefixed:

- `SOVEREIGNTY-SCAR-CREATOR-V1`
- `SOVEREIGNTY-SCAR-AUTHORIZATION-V1`

The authorization message binds the decision, authority, policy, operation, scope, outcome, and lease. The creator message binds the event, payload digest, and creator identity.

## Compatibility and recovery

Version 1.2.0 applies the new requirement to **new writes**. Existing historical SCAR rows are not rewritten, backfilled, or deleted; they remain verifiable under their original stored event format. An old event missing the three planes cannot be appended as a new event. Preserve it as historical evidence and emit a new, properly attributed reconciliation event if required.

## Tests

Rust:
```sh
cargo test --workspace
```

Python:
```sh
PYTHONPATH=governance-contract pytest -q governance-contract/tests
```

Tests reject missing planes, collapsed creator/authority identities, reused signing keys/signatures, flat signer aliases, and signature-purpose confusion. Rust tests also verify that the two role-specific signatures are sent to the verifier using different domain-separated messages.
