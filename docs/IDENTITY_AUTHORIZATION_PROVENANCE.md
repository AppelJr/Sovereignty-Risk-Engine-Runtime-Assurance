# Identity, Authorization, and Provenance Contract

## Typed separation

| Axis | Type / field | Meaning | Authority |
|---|---|---|---|
| Creator identity | `CreatorId` | Who authored the task or artifact | Attribution only |
| Authorization subject | `PrincipalId` | Which principal requests an operation | Subject of policy evaluation |
| Authorization decision | `AuthorizationDecision` | Allow, deny, or require human approval | Policy engine only |
| Governance owner | `IdentityId` | Owner identity attached to the principal | Ownership metadata; not a permission grant |
| Provenance source | `SourceRef` | Originating repository/artifact reference | Evidence metadata |
| Provenance process | `ProcessRef` | Process/workflow that produced the artifact | Evidence metadata |
| Artifact digest | `ArtifactDigest` | Digest-shaped identifier for source bytes | Integrity reference only |
| Envelope digest | `EnvelopeDigest` | Digest-shaped identifier for task-envelope bytes | Integrity reference only |

## Prohibitions

- Do not collapse creator, authorization subject, governance owner, and signer into one identifier.
- Do not place creator identity or provenance into an authorization decision field.
- Do not treat a provenance digest as a signature or signer identity.
- Do not infer permission from creator identity, source reference, process reference, or digest validity.
- Do not claim BLAKE3, cryptographic verification, SCAR persistence, or signed provenance from this crate. The current validator checks 64 hexadecimal characters only.

## Evaluation order

1. Validate task envelope shape.
2. Require creator identity.
3. Validate source/process references and digest shapes.
4. Bind the authorization request to the authenticated PrincipalId.
5. Evaluate capability, scope, expiry, audit requirement, and human-approval rule in the policy engine.
6. Preserve creator and provenance separately in DecisionEvidence.
7. Route only the resulting AuthorizationDecision.

The council remains evidence-only. It cannot authorize, mutate policy, or grant capabilities.
