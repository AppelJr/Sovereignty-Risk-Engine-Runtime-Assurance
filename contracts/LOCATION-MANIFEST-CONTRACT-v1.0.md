# LOCATION MANIFEST CONTRACT v1.0

**Status:** Proposed for owner review  
**Authority:** Human Owner  
**Repo:** AppelJr/Sovereignty-Risk-Engine-Runtime-Assurance  
**Scope:** Cross-surface artifact location index  
**Implementation status:** NOT_STARTED

---

## 1. Purpose

Provide one append-only index that records where every governed artifact
lives across device, disk, repo, and archive surfaces. Search becomes a
registry lookup instead of a repeated excavation. The manifest itself is
SCAR-bound so relocation or duplication without an index write is detectable.

## 2. Row Schema

| Field | Type | Rule |
|-------|------|------|
| `artifact_id` | BLAKE3 hex (64) | Digest of raw bytes. Identity is content-addressed. |
| `path` | string | Canonical path on the named surface. |
| `surface` | enum | `device` \| `disk` \| `repo` \| `archive` |
| `timestamp` | ISO-8601 UTC | Creation time of this row. |
| `canonical` | bool | At most one `true` per `artifact_id`. |
| `scar_ref` | string | Sequence + signature binding this row to the SCAR chain. |

Optional extension fields (when present):

| Field | Type | Rule |
|-------|------|------|
| `alias_of` | BLAKE3 hex | When this row is a replica of another `artifact_id`. |
| `classification` | enum | `active` \| `archive` \| `quarantine` \| `unverified` |
| `provenance` | string | Short origin note (import, genesis, migration). |

## 3. Invariants

1. **Append-only.** No update. No delete. Same discipline as the SCAR ledger.
2. **Content address.** `artifact_id` is the BLAKE3 of the bytes. Filename is never identity.
3. **One canonical.** A second row claiming `canonical: true` for an existing `artifact_id` is a **conflict event**, not an overwrite.
4. **Replica rows are allowed.** Same `artifact_id`, different `path`/`surface` = replica record.
5. **Archive wall.** The `archive` surface never writes into the active ledger as a continuation. Archive material enters only through an explicit **IMPORT** event that:
   - receives a new active sequence number,
   - receives a new signature,
   - cites the archive hash as reference only.
6. **Manifest is itself SCAR-bound.** Every row carries a `scar_ref`. A filesystem object with no matching manifest row is an integrity gap.

## 4. Transition Rules

| Operation | Effect |
|-----------|--------|
| `REGISTER` | New row for a newly created artifact. `canonical` may be true if no prior canonical exists. |
| `REPLICATE` | New row, same `artifact_id`, different path/surface. `canonical` must be false. |
| `IMPORT` | Archive → active. New sequence, new signature, old hash cited. |
| `CONFLICT` | Attempted second canonical. Row is recorded as conflict; prior canonical unchanged. |
| `QUARANTINE` | Classification flip to quarantine. New row; prior rows remain. |

Any transition that cannot emit its SCAR row **fails closed**. The manifest does not move. Caller receives `UNPROVEN`.

## 5. Query Contract

`find(artifact_id | path_prefix | surface)` returns every matching row with:

- `artifact_id`
- `path`
- `surface`
- `canonical`
- `scar_ref`
- `classification` (if present)

No silent filtering. Missing surfaces are reported as `NOT_PRESENT`, never as empty success.

## 6. Failure Modes

| Condition | Result |
|-----------|--------|
| Missing SCAR binding | `UNPROVEN` — no row written |
| Second canonical claim | `CONFLICT` event recorded; prior canonical stands |
| Archive write into active chain | Denied — must use `IMPORT` |
| Path exists, no manifest row | Integrity gap — report, do not invent |
| Hash mismatch on read-back | Chain verification failure — fail closed |

## 7. Relationship to Existing Surfaces

- **SCAR ledger:** Manifest rows are events. They do not replace SCAR; they reference it.
- **evidence-contract crate:** Natural home for the row type and verification helpers.
- **Archive volume:** Mounted read-only after close. Its root BLAKE3 is sealed at close time and never mutated by the active side.
- **Terminology migration:** Operates only on rows classified `active`. Archive rows are never rewritten.

## 8. Non-claims

- This contract does not implement durable storage.
- This contract does not perform ML-DSA-87 signing; signing is an owner-gate responsibility.
- This contract does not claim the historical packet detector has been located.
- This contract does not authorize any write to `main`.

## 9. Acceptance Gate

Owner review required before any implementation commit lands on `main`.
PR path only. No direct push to protected branch.

---

**VAULTED • APPEND-ONLY • CONTENT-ADDRESSED • SCAR-BOUND**
