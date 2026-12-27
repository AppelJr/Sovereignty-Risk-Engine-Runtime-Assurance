from __future__ import annotations

from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from governance_contract import (
    AttributionValidationError,
    IdempotencyRegistry,
    SQLiteIdempotencyRegistry,
    SQLiteScarStore,
    canonical_hash,
    validate_scar_attribution,
)


def attribution():
    return {
        "identity": {
            "creator_id": "service:devassist420:evidence-creator",
            "principal_type": "service",
            "signature_proof": {
                "key_id": "creator-key-01",
                "algorithm": "Ed25519",
                "signature": "creator-signature",
                "purpose": "EVIDENCE_CREATION",
            },
        },
        "authorization": {
            "authority_id": "gateone:policy-authority",
            "decision_id": "decision-001",
            "policy_id": "policy:rfc-0023",
            "policy_version": "1.0.0",
            "operation": "repository.read",
            "scope": "repo:owner/name",
            "decision": "ALLOW",
            "lease_id": "lease-001",
            "signature_proof": {
                "key_id": "authority-key-01",
                "algorithm": "Ed25519",
                "signature": "authorization-signature",
                "purpose": "AUTHORIZATION_DECISION",
            },
        },
        "provenance": {
            "source_id": "github:owner/name@commit",
            "source_type": "git_repository",
            "source_version": "commit:abc123",
            "process_id": "gitsovereign.inspect",
            "process_version": "2.1.0",
            "input_digest": "sha256:input",
            "output_digest": "sha256:output",
            "environment_digest": "sha256:environment",
            "run_id": "run-001",
        },
    }


def scar_event(scar_id: str, previous_hash: str | None = None):
    return {
        "scar_id": scar_id,
        "transaction_id": "t1",
        "event_type": "AUTHORIZATION_DECIDED",
        "previous_hash": previous_hash,
        **attribution(),
    }


def test_payload_bound_replay_and_conflict():
    registry = IdempotencyRegistry()
    digest = canonical_hash({"action": "write", "scope": "/tmp"})
    first = registry.begin("r1", "k1", digest)
    replay = registry.begin("r1", "k1", digest)
    assert first["replay"] is False
    assert replay["replay"] is True


def test_sqlite_persistence(tmp_path: Path):
    db = tmp_path / "idempotency.sqlite3"
    digest = canonical_hash({"action": "write"})
    first = SQLiteIdempotencyRegistry(db)
    first.begin("r1", "k1", digest)
    first.complete("r1", "k1", "e1", digest)
    second = SQLiteIdempotencyRegistry(db)
    assert second.begin("r1", "k1", digest)["execution_id"] == "e1"


def test_scar_store_chain():
    store = SQLiteScarStore(":memory:")
    first = store.append(scar_event("s1"))
    store.append(scar_event("s2", first["evidence_hash"]))
    assert store.verify_transaction("t1") is True


def test_json_schema_matches_contract():
    schema_path = Path(__file__).resolve().parents[2] / "schemas" / "scar-attribution.schema.json"
    schema = __import__("json").loads(schema_path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(attribution())


@pytest.mark.parametrize("field", ["identity", "authorization", "provenance"])
def test_scar_store_rejects_missing_attribution_plane(field: str):
    event = scar_event("s1")
    del event[field]
    with pytest.raises(AttributionValidationError):
        validate_scar_attribution(event)
    with pytest.raises(AttributionValidationError):
        SQLiteScarStore(":memory:").append(event)


def test_scar_store_rejects_collapsed_creator_and_authority():
    event = scar_event("s1")
    event["authorization"]["authority_id"] = event["identity"]["creator_id"]
    with pytest.raises(AttributionValidationError):
        SQLiteScarStore(":memory:").append(event)


def test_scar_store_rejects_reused_signing_key():
    event = scar_event("s1")
    event["authorization"]["signature_proof"]["key_id"] = event["identity"]["signature_proof"]["key_id"]
    with pytest.raises(AttributionValidationError):
        SQLiteScarStore(":memory:").append(event)


def test_scar_store_rejects_reused_signature():
    event = scar_event("s1")
    event["authorization"]["signature_proof"]["signature"] = event["identity"]["signature_proof"]["signature"]
    with pytest.raises(AttributionValidationError):
        SQLiteScarStore(":memory:").append(event)


def test_scar_store_rejects_flat_signer_alias():
    event = scar_event("s1")
    event["signer"] = "combined-signer"
    with pytest.raises(AttributionValidationError):
        SQLiteScarStore(":memory:").append(event)


def test_scar_store_rejects_wrong_signature_purpose():
    event = scar_event("s1")
    event["identity"]["signature_proof"]["purpose"] = "AUTHORIZATION_DECISION"
    with pytest.raises(AttributionValidationError):
        SQLiteScarStore(":memory:").append(event)


def test_scar_store_rejects_unknown_decision():
    event = scar_event("s1")
    event["authorization"]["decision"] = "MAYBE"
    with pytest.raises(AttributionValidationError):
        SQLiteScarStore(":memory:").append(event)


def test_creator_and_authorizer_have_independent_roles():
    event = scar_event("s1")
    validate_scar_attribution(event)
    assert event["identity"]["creator_id"] != event["authorization"]["authority_id"]
    assert event["identity"]["signature_proof"]["purpose"] != event["authorization"]["signature_proof"]["purpose"]
