# Dashboard projection API contract v1

This document defines the read-only adapter contract consumed by dashboard/index.html. It does not implement or replace backend services.

## Endpoint

GET /api/v1/dashboard/projection

- Content-Type: application/json
- Optional read-only bearer authentication may be required.
- Backend must independently authenticate and authorize every read.
- Bind to loopback or an owner-controlled private interface.
- Configure CORS explicitly for the local dashboard origin.

## Required JSON envelope

    {"schema_version":"1.0","generated_at":"2027-01-01T00:00:00Z","source":"runtime-projection-adapter","provenance":{"source_ref":"opaque-reference","integrity":"UNVERIFIED"},"overall_status":"MISSING","sections":{"principals":[],"runtime":[],"dependencies":[],"evidence":[],"activity":[],"council":[],"findings":[],"compliance":[],"scar":[]},"missing":{"scar":{"status":"MISSING","reason":"SCAR verifier adapter not connected"}}}

The envelope above is a contract example, not runtime evidence. Empty or unavailable data must remain explicitly missing. Never manufacture healthy states.

## Security and privacy

- Dashboard issues GET only; it has no approval, policy, evidence-write, storage-write, or ledger-write operation.
- Dashboard does not submit conversation content, model context, or private owner data.
- Bearer token remains in page memory only; it is not stored or exported.
- Local JSON import is parsed in-browser. Export downloads the currently displayed projection to the device.
- Public API hosts are rejected by the UI. Backend enforcement remains mandatory.
- Ordered event streaming is not claimed until a real backend stream contract exists.