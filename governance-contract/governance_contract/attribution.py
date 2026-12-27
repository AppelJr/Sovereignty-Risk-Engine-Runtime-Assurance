from __future__ import annotations

from collections.abc import Mapping
from typing import Any


class AttributionValidationError(ValueError):
    """Raised when a SCAR event collapses creator, authorization, or provenance."""


ALLOWED_DECISIONS = frozenset({
    "ALLOW",
    "DENY",
    "ALLOW_WITH_APPROVAL",
    "REQUIRE_CONFIRMATION",
})


def _object(value: Any, field: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise AttributionValidationError(f"{field} must be an object")
    return value


def _required_text(value: Mapping[str, Any], field: str, prefix: str) -> str:
    item = value.get(field)
    if not isinstance(item, str) or not item.strip():
        raise AttributionValidationError(f"{prefix}.{field} must be a non-empty string")
    return item


def _signature_proof(value: Mapping[str, Any], expected_purpose: str, prefix: str) -> tuple[str, str]:
    proof = _object(value.get("signature_proof"), f"{prefix}.signature_proof")
    key_id = _required_text(proof, "key_id", f"{prefix}.signature_proof")
    _required_text(proof, "algorithm", f"{prefix}.signature_proof")
    signature = _required_text(proof, "signature", f"{prefix}.signature_proof")
    purpose = _required_text(proof, "purpose", f"{prefix}.signature_proof")
    if purpose != expected_purpose:
        raise AttributionValidationError(
            f"{prefix}.signature_proof.purpose must be {expected_purpose}"
        )
    return key_id, signature


def validate_scar_attribution(event: Mapping[str, Any]) -> None:
    """Require independent creator, authorization, and provenance records.

    This is structural validation only. It does not cryptographically verify
    signatures or establish trust in the referenced keys.
    """
    if not isinstance(event, Mapping):
        raise AttributionValidationError("SCAR event must be an object")

    if "signer" in event or "signer_id" in event:
        raise AttributionValidationError(
            "ambiguous top-level signer fields are forbidden; use identity and authorization"
        )

    identity = _object(event.get("identity"), "identity")
    authorization = _object(event.get("authorization"), "authorization")
    provenance = _object(event.get("provenance"), "provenance")

    creator_id = _required_text(identity, "creator_id", "identity")
    _required_text(identity, "principal_type", "identity")
    authority_id = _required_text(authorization, "authority_id", "authorization")
    if creator_id == authority_id:
        raise AttributionValidationError(
            "identity.creator_id and authorization.authority_id must be distinct role identities"
        )

    creator_key, creator_signature = _signature_proof(
        identity, "EVIDENCE_CREATION", "identity"
    )
    authority_key, authority_signature = _signature_proof(
        authorization, "AUTHORIZATION_DECISION", "authorization"
    )
    if creator_key == authority_key:
        raise AttributionValidationError(
            "creator and authorization signatures must use distinct key identities"
        )
    if creator_signature == authority_signature:
        raise AttributionValidationError(
            "creator and authorization signatures must be independently produced"
        )

    for field in (
        "decision_id",
        "policy_id",
        "policy_version",
        "operation",
        "scope",
        "decision",
    ):
        _required_text(authorization, field, "authorization")
    if authorization["decision"] not in ALLOWED_DECISIONS:
        raise AttributionValidationError("authorization.decision is not a supported outcome")
    lease_id = authorization.get("lease_id")
    if lease_id is not None and (not isinstance(lease_id, str) or not lease_id.strip()):
        raise AttributionValidationError("authorization.lease_id must be null or non-empty")

    for field in (
        "source_id",
        "source_type",
        "source_version",
        "process_id",
        "process_version",
        "input_digest",
        "output_digest",
        "environment_digest",
        "run_id",
    ):
        _required_text(provenance, field, "provenance")
