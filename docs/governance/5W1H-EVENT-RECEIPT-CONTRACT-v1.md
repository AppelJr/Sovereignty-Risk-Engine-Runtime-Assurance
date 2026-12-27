# 5W1H Event Receipt Contract v1

## Purpose and status

This repository adopts a common, machine-readable event-receipt shape for auditable operations. The Risk Engine evaluates risk and assurance evidence. It does not grant owner authority, dispatch protected actions, or replace GateOne authorization.

This PR adds a **versioned data contract only**. It does not claim that existing runtime paths emit, validate, sign, persist, or independently verify these receipts. Runtime enforcement remains **NOT IMPLEMENTED / NOT RUN** until wired to the relevant operation and verified against executable tests on the exact commit.

## Mandatory 5W1H fields

Every recorded provider invocation, repository operation, protected transition, recovery action, and verification attempt must carry all six fields:

| Field | Requirement |
|---|---|
| Who | Actor identity or accountable process. Identity is not permission. |
| What | Exact operation or event. |
| When | UTC timestamp in RFC 3339 / ISO 8601 date-time form. |
| Where | Repository, device, service, resource, and/or path in scope. Use an explicit `UNKNOWN` when not observable. |
| Why | Stated purpose or triggering condition. |
| How | Mechanism, tool/process, and material execution path. |

The machine-readable schema requires each field. Unknown or unobservable values must be stated explicitly; they must not be silently converted to `false`, omitted, or guessed.

## Required companion fields

- `authorization`: decision, authority reference (or null if unavailable), and exact scope. A creator/actor is not automatically authorized.
- `memory_loaded`: true, false, or null when unobservable.
- `network_accessed`: true, false, or null when unobservable.
- `files_changed`: exact paths, an empty array when verified unchanged, or null when unobservable.
- `result`: one of PASS, FAIL, NOT_RUN, BLOCKED, UNPROVEN, INSUFFICIENT_EVIDENCE, or STALE.
- `evidence_refs`: references to reproducible logs, test output, commit IDs, or other supporting artifacts. Do not place secrets or private prompts here.

## Authority and evidence boundaries

1. Human owner acceptance remains the authority for protected implementation scope. A PR is not merge or deployment authorization.
2. Identity, authorization, and provenance remain separate dimensions.
3. Providers and coordinators are execution/routing components, never authority sources.
4. A PASS requires evidence tied to the exact operation and artifact. A schema-valid receipt alone does not prove the operation occurred or succeeded.
5. Hash-chain integrity, digital signatures, WORM retention, remote anchoring, and independent verification are separate controls. This schema claims none of them.
6. Historical July architecture material supplied by the owner is historical input, not proof of current files, current runtime wiring, or present-day repository state.

## Validation boundary

The schema is at `schemas/5w1h-event-receipt-v1.schema.json` and uses JSON Schema Draft 2020-12. A consumer must validate against this exact version and fail closed on malformed or incomplete receipts. Until a consumer and negative tests are added, runtime conformance is **NOT RUN**.

## Change record (5W1H)

- **Who:** maintenance contribution under the authorized AppelJr GitHub connection; human owner retains final acceptance.
- **What:** add the versioned 5W1H event-receipt schema and this repository-specific contract note.
- **When:** 2026-12-26 (UTC date; commit timestamps are authoritative for exact time).
- **Where:** this repository, on branch `maintenance/5w1h-receipt-contract-20261226`; no default-branch or upstream-repository changes.
- **Why:** establish a consistent, evidence-oriented receipt contract without asserting that historical tree entries or current runtime capabilities are verified.
- **How:** isolated branch, additive files, pull request, and repository CI/review.

