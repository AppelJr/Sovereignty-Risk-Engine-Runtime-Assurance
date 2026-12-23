# Human Owner Approval Contract v1

## Authority model

The human owner's registered `IdentityId` is the authority root. A `Principal` is an execution subject; its `governance_owner` identifies the owner authority that governs it. Creator identity and provenance remain separate evidence planes.

An owner approval is an explicit, signed, one-request decision. It is not inferred from a role string, a request body field, a model response, a repository commit signature, or a council result.

## Required approval envelope

- owner `authority_id`
- exact `principal_id`
- exact `request_id` and canonical `blake3:` request digest over the complete task/provenance envelope
- unique `decision_id`
- exact `policy_version`
- exact capability action and scope
- `ACCEPT` or `DENY`
- issued-at and expiry timestamps
- one-time nonce
- primary ML-DSA-87 signature proof
- companion Ed25519 signature proof

The signed message is length-prefixed and domain-separated with `SOVEREIGNTY-OWNER-APPROVAL-V1`. It binds every field above, including the full BLAKE3 request digest. Genesis computes that digest over task ID, requester, creator, intent, scope, source/process provenance, artifact digest, and envelope digest. Scope matching is exact; wildcard expansion is rejected.

## Verification sequence

1. The policy engine evaluates the ordinary request and preserves principal-mismatch and audit-required denials.
2. An owner approval may resolve only a human-approval-required decision or an exact capability/scope mismatch.
3. The authority ID must equal the principal's registered governance owner.
4. The principal, request, policy version, operation, and scope must match exactly.
5. The approval must be current and unexpired.
6. The key registry must confirm both key IDs are active and bound to that owner.
7. The injected signature verifier independently verifies ML-DSA-87 and Ed25519 over the same domain-separated message.
8. A durable replay guard atomically consumes the owner nonce and decision ID.
9. Only then does ACCEPT yield `Allowed`; DENY remains `Denied`.

## Required production adapters

The Rust policy engine requires three explicit dependencies at the call site:

- `SignatureVerifier`: real ML-DSA-87 and Ed25519 verification; no permissive default.
- `OwnerKeyRegistry`: pinned, revocable owner-key bindings; key IDs alone are not trust.
- `OwnerReplayGuard`: durable, atomic nonce consumption; in-memory storage is test-only.

The repository currently contains the typed policy contract and unit-test fakes. This document does not claim that a production key registry, PQC verifier, durable replay store, device keychain, or DevAssist420 transport adapter is already connected. The owner approval API must not be treated as live until those concrete adapters and runtime tests are wired.

## Explicit separation

- Identity: who the human owner or execution principal is.
- Authorization: the signed owner decision and the policy result.
- Provenance: which source and process produced the evidence.

None of these fields substitutes for another. The model, council, tool, and orchestrator cannot mint an owner approval.