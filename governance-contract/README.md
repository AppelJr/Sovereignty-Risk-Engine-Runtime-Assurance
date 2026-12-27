# Governance Contract v1.2.0

This package provides canonical SCAR hashing, payload-bound idempotency, safe SQLite migration, append-only SQLite SCAR storage, and mandatory three-plane attribution for new SCAR writes.

## Three-plane SCAR attribution

Every new event appended to `SQLiteScarStore` must contain separate `identity`, `authorization`, and `provenance` objects. Creator and authorization signatures have separate purposes, key identities, and signed contexts. A flat `signer` or `signer_id` field is rejected.

The Python store validates structure and role separation; it does not cryptographically validate signatures or trust roots. See [the complete contract](../docs/SCAR_THREE_PLANE_ATTRIBUTION.md) and [the JSON Schema](../schemas/scar-attribution.schema.json).

## Idempotency API

```python
begin(request_id, idempotency_key, payload_digest)
complete(request_id, idempotency_key, execution_id, payload_digest)
get(request_id, idempotency_key, payload_digest)
clear(request_id, idempotency_key)
```

Same key and digest replays the stored result. A different digest raises `IdempotencyConflictError`. Legacy records remain unbound until explicitly bound.

## Validation

```bash
python -m pip install -r requirements.txt
PYTHONPATH=. pytest -q tests
```
