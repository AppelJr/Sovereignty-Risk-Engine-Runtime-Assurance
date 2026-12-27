# LOCATION MANIFEST CONTRACT v1.0

**Status:** Proposed for owner review  
**Authority:** Human Owner  
**Repo:** AppelJr/Sovereignty-Risk-Engine-Runtime-Assurance  
**Branch:** `feat/location-manifest-contract`  
**Scope:** Cross-surface artifact location index  
**Implementation status:** NOT_STARTED

---

## 1. Purpose

Provide one append-only index that records where every governed artifact
lives across device, disk, repo, and archive surfaces. Search becomes a
registry lookup instead of a repeated excavation. The manifest is
SCAR-bound so unrecorded relocation, replication, or state transitions can
be detected during reconciliation.

This contract defines the location-manifest data and verification
requirements. It does not implement storage, authorize filesystem changes,
or replace the governing identity, authorization, provenance, SCAR, or
cryptographic contracts.

## 2. Normative cryptographic profile

The artifact identifier is pinned to the established Sovereignty profile:

| Property | Required value |
|----------|---------------|
| Profile | `SOVEREIGNTY-BLAKE3-512-V1` |
| Algorithm | BLAKE3 |
| Output length | 64 bytes |
| Output size | 512 bits |
| Encoding | lowercase hexadecimal |
| Encoded length | exactly 128 hexadecimal characters |
| Input | exact artifact bytes, in their stored byte order |

The digest operation MUST request a 64-byte BLAKE3 output. A 32-byte
BLAKE3 digest MUST NOT be zero-extended, relabeled, or accepted as this
profile. A 64-character hexadecimal BLAKE3 value is a 256-bit value and
is invalid for this contract.

The identifier is the lowercase-hex encoding of the 64 output bytes. No
prefix, truncation, padding, case folding, whitespace, or alternate
encoding is permitted.

The digest input is the exact byte sequence of the artifact being
identified. Implementations MUST NOT parse and reserialize, normalize
newlines, normalize Unicode, remove metadata, or otherwise transform the
bytes before hashing. If an application needs a canonical serialization,
that serialization must be defined by its own artifact contract before
those resulting bytes are passed to this profile.

There is no implicit algorithm negotiation or fallback. An unavailable,
unknown, malformed, or mismatched profile MUST fail closed and return
`UNPROVEN` or `BLOCKED`; it MUST NOT silently select BLAKE3-256,
SHA-256, SHA3-512, or another digest.

This section pins the location-manifest artifact identifier only. It does
not modify the shared algorithm registry, PQC/signature stack, or any
other repository or contract.

## 3. Row schema

| Field | Type | Rule |
|-------|------|------|
| `artifact_id` | BLAKE3-512 lowercase hex | Exactly 128 lowercase hexadecimal characters produced by `SOVEREIGNTY-BLAKE3-512-V1` over the exact artifact bytes. |
| `path` | string | Canonical path on the named surface; must resolve within that surface's declared root. |
| `surface` | enum | `device` | `disk` | `repo` | `archive` |
| `timestamp` | ISO-8601 UTC | Creation time of this row; provenance and trust of the clock are not implied by syntax alone. |
| `canonical` | bool | At most one `true` per `artifact_id` within the applicable active manifest scope. |
| `scar_ref` | string | Stable reference to the SCAR event that records this row transition. Resolution and verification are required; a sequence label alone is insufficient proof. |

Optional extension fields (when present):

| Field | Type | Rule |
|-------|------|------|
| `alias_of` | BLAKE3-512 lowercase hex | Exactly 128 lowercase hexadecimal characters. Identifies a distinct artifact to which this artifact is explicitly related; MUST NOT be used to represent a byte-identical replica. |
| `classification` | enum | `active` | `archive` | `quarantine` | `unverified` |
| `provenance` | string | Short origin note (import, genesis, migration); not a substitute for verifiable provenance evidence. |

Unknown fields MUST NOT be interpreted as authorization or as a change to
the cryptographic profile. A future incompatible row format requires a
versioned contract change and explicit owner review.

## 4. Invariants

1. **Append-only.** No in-place update and no delete. Corrections and state
   changes are represented by new events/rows that preserve prior evidence.
2. **Content address.** `artifact_id` is the BLAKE3-512 digest of the exact
   artifact bytes under `SOVEREIGNTY-BLAKE3-512-V1`. A filename or path is
   never artifact identity.
3. **Exact profile.** All readers, writers, importers, replicas, and
   verifiers MUST enforce the same 64-byte output and 128-character
   lowercase-hex representation. No per-surface defaults or fallback
   algorithms are permitted.
4. **One canonical.** A second row claiming `canonical: true` for an
   existing `artifact_id` in the same active manifest scope is a
   **conflict event**, not an overwrite. The prior canonical claim remains
   intact pending an explicitly governed resolution.
5. **Replica identity.** Byte-identical copies have the same
   `artifact_id`; a new path or surface is represented by a new replica
   row with `canonical: false`. A replica does not acquire a new identity
   merely because its location changes.
6. **Alias distinction.** `alias_of` expresses an explicit relationship
   between distinct artifact identities. It MUST NOT replace the shared
   `artifact_id` used for byte-identical replicas.
7. **Path containment.** A path must resolve within its declared surface
   root. Traversal outside the root, unresolved symlinks, ambiguous path
   normalization, or an unresolvable surface identity MUST fail closed;
   implementations must not infer a safe path.
8. **Archive wall.** The `archive` surface never writes into the active
   ledger as a continuation. Archive material enters only through an
   explicit **IMPORT** event that:
   - receives a new active sequence number;
   - receives a new signature under the existing governing signature
     contract; and
   - cites the archive digest as reference evidence without rewriting
     the archived source.
9. **SCAR binding.** Every row carries a `scar_ref` resolving to the event
   that records the transition. The verifier must validate the referenced
   event, its sequence and digest binding, and the applicable signature
   evidence under the existing SCAR contract.
10. **No authority by metadata.** A manifest row, digest, path, timestamp,
    alias, or SCAR reference does not grant identity, authorization,
    capability, or permission to execute an operation.
11. **No silent omission.** Queries and reconciliation must distinguish
    absence from inability to inspect. Missing, inaccessible, and
    unverified surfaces must not be reported as successful empty results.

## 5. Transition rules

| Operation | Effect |
|-----------|--------|
| `REGISTER` | New row for a newly observed artifact. `canonical` may be true only if no prior canonical exists in the active scope. |
| `REPLICATE` | New row for byte-identical content at a different path/surface. Same `artifact_id`; `canonical` must be false. |
| `IMPORT` | Archive to active. New active sequence and new signature; original archive digest remains reference evidence. |
| `CONFLICT` | Attempted second canonical claim. Record the conflict; do not overwrite or silently select a winner. |
| `QUARANTINE` | Record a quarantine transition as a new row/event; prior rows remain available as history. |
| `RECONCILE` | Compare observed surfaces with manifest rows and report every discrepancy without silently repairing it. |

Any transition that cannot emit and bind its required SCAR event fails
closed. The manifest does not advance. Caller receives `UNPROVEN` or
`BLOCKED` with the reason preserved.

A transition must not be treated as complete merely because a file write
or digest calculation succeeded. Persistence, read-back, SCAR binding,
signature verification, and independent verification are separate
evidence requirements under their governing contracts.

## 6. Query and reconciliation contract

`find(artifact_id | path_prefix | surface)` returns every matching row
and does not silently filter results. Each result includes:

- `artifact_id`
- `path`
- `surface`
- `canonical`
- `scar_ref`
- `classification` (if present)
- `alias_of` (if present)

The query layer must preserve duplicate and conflict evidence. It must not
collapse distinct rows merely because they share an artifact identifier.

Surface reconciliation uses explicit outcomes:

- `PRESENT`: observed object matches the row's artifact identifier.
- `NOT_PRESENT`: the surface was successfully inspected and the object
  was not found.
- `UNAVAILABLE`: the surface could not be inspected.
- `UNVERIFIED`: an object was observed but its identity or evidence could
  not be verified.
- `CONFLICT`: observed state contradicts one or more manifest claims.

A missing surface is reported as `NOT_PRESENT`, never as an empty success.
An inaccessible surface is `UNAVAILABLE`, not `NOT_PRESENT`.

## 7. Failure modes

| Condition | Result |
|-----------|--------|
| Digest profile unavailable or unknown | `BLOCKED`; no fallback and no row written |
| 32-byte BLAKE3 digest or 64-character hex supplied | `FAIL`; invalid profile length |
| Malformed, uppercase, padded, or non-hex identifier | `FAIL`; invalid encoding |
| Artifact bytes do not reproduce `artifact_id` | `FAIL`; content identity mismatch |
| Missing or unresolved SCAR binding | `UNPROVEN`; no row written |
| SCAR signature missing, invalid, or unverifiable | `UNPROVEN`; no authenticity claim |
| Second canonical claim | `CONFLICT` event recorded; prior canonical stands |
| Path escapes surface root or symlink resolution is ambiguous | `BLOCKED`; no path accepted |
| Archive write into active chain | Denied; must use `IMPORT` |
| Path exists, no manifest row | Integrity gap; report, do not invent |
| Surface cannot be inspected | `UNAVAILABLE`; do not report absence |
| Hash mismatch on read-back | Verification failure; fail closed |

## 8. Relationship to existing surfaces

- **SCAR ledger:** Manifest rows are location-index events. They do not
  replace SCAR; they reference it. Hash-chain integrity, signature
  authenticity, authorization, and independent verification remain
  distinct checks.
- **Existing signature/PQC contract:** Signature algorithms, key
  identifiers, key custody, signer authorization, and signature
  verification are governed by the existing contract. This document
  neither changes nor weakens that stack.
- **evidence-contract crate:** A potential implementation home for the
  row type and verification helpers; this contract does not claim that
  the crate currently implements the manifest.
- **Archive volume:** Mounted read-only after close. Its root BLAKE3-512
  digest is sealed at close time under the established profile and is not
  mutated by the active side.
- **Terminology migration:** Operates only on rows classified `active`.
  Archive rows are never rewritten.

## 9. Non-claims

- This contract does not implement durable storage, locking, atomic
  publication, rollback resistance, or remote anchoring.
- This contract does not implement a BLAKE3 provider or claim known-answer
  tests have passed.
- This contract does not perform ML-DSA-87 or Ed25519 signing; signing and
  verification remain governed by the existing signature/SCAR contracts.
- This contract does not establish trusted time merely from an
  ISO-8601-formatted timestamp.
- This contract does not prove that every device, disk, repository, or
  archive surface has been discovered or inspected.
- This contract does not claim the historical packet detector has been
  located.
- This contract does not authorize writes to `main`, merges, deployment,
  or changes to any other repository or contract.

## 10. Acceptance gate

Owner review is required before implementation or acceptance on `main`.
Changes remain on the authorized feature branch and PR path. No direct
push to a protected branch.

Implementation status remains **NOT_STARTED** until executable storage,
digest-provider, SCAR-binding, signature-verification, reconciliation,
and independent-verifier evidence is produced. Documentation alone is
not runtime conformance.

---

**VAULTED • APPEND-ONLY • CONTENT-ADDRESSED • SCAR-BOUND**
