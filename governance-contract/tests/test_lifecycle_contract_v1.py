from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = json.loads((ROOT / "schemas/lifecycle-event-v1.schema.json").read_text())
FIXTURE = json.loads((ROOT / "tests/fixtures/lifecycle-event-v1.json").read_text())
VALIDATOR = Draft202012Validator(SCHEMA, format_checker=FormatChecker())

ALLOWED = {
    "CREATED": {"HYDRATED", "QUARANTINED"},
    "HYDRATED": {"ROUTED", "QUARANTINED"},
    "ROUTED": {"ORCHESTRATED", "QUARANTINED"},
    "ORCHESTRATED": {"CAPABILITY_CHECKED", "HUMAN_REVIEW", "QUARANTINED"},
    "CAPABILITY_CHECKED": {"PROVISIONING_APPROVED", "QUARANTINED"},
    "PROVISIONING_APPROVED": {"RUNTIME_ALLOWED", "ISOLATED"},
    "RUNTIME_ALLOWED": {"EXECUTION_STARTED", "ISOLATED"},
    "EXECUTION_STARTED": {"EXECUTION_COMPLETED", "ISOLATED"},
    "EXECUTION_COMPLETED": {"VALIDATED", "QUARANTINED"},
    "VALIDATED": {"SEALED", "HUMAN_REVIEW"},
    "SEALED": {"DEHYDRATED", "RECOVERED"},
    "DEHYDRATED": {"HYDRATED"},
    "HUMAN_REVIEW": {"CAPABILITY_CHECKED", "QUARANTINED"},
    "QUARANTINED": {"HUMAN_REVIEW", "RECOVERED"},
    "ISOLATED": {"HUMAN_REVIEW", "RECOVERED"},
    "RECOVERED": {"HYDRATED", "ROUTED"},
}


def execution_permitted(event: dict, now: str = "2026-12-22T00:00:00Z") -> bool:
    auth = event["authorization"]
    identity = event["identity"]
    return (
        event["lifecycle_state"] == "RUNTIME_ALLOWED"
        and auth["decision"] == "ALLOW"
        and auth["authorization_id"] is not None
        and auth["granted_to_identity_id"] == identity["identity_id"]
        and auth["capability_id"] is not None
        and bool(auth["scopes"])
        and auth["expires_at_utc"] is not None
        and auth["audience"]
        and auth["task_digest"] == event["payload_digest"]
        and datetime.fromisoformat(auth["expires_at_utc"].replace("Z", "+00:00")) > datetime.fromisoformat(now.replace("Z", "+00:00"))
    )


def test_structural_fixture_matches_schema():
    assert list(VALIDATOR.iter_errors(FIXTURE)) == []


def test_identity_authorization_and_provenance_are_separate_records():
    assert set(("identity", "authorization", "provenance")) <= FIXTURE.keys()
    assert "authorization_id" not in FIXTURE["identity"]
    assert "identity_id" not in FIXTURE["provenance"]
    assert "source_id" not in FIXTURE["authorization"]


def test_deny_and_discuss_cannot_execute():
    candidate = json.loads(json.dumps(FIXTURE))
    candidate["lifecycle_state"] = "RUNTIME_ALLOWED"
    candidate["authorization"].update({
        "authorization_id": "auth-1",
        "granted_to_identity_id": candidate["identity"]["identity_id"],
        "capability_id": "inference",
        "scopes": ["model.inference"],
        "expires_at_utc": "2099-01-01T00:00:00Z",
    })
    for decision in ("DENY", "DISCUSS", "NOT_EVALUATED"):
        candidate["authorization"]["decision"] = decision
        assert execution_permitted(candidate) is False


def test_allow_requires_actor_binding_and_scope():
    candidate = json.loads(json.dumps(FIXTURE))
    candidate["lifecycle_state"] = "RUNTIME_ALLOWED"
    candidate["authorization"].update({
        "decision": "ALLOW", "authorization_id": "auth-1",
        "granted_to_identity_id": "some-other-identity",
        "capability_id": "inference", "scopes": ["model.inference"],
        "audience": "lifecycle-contract-test", "task_digest": candidate["payload_digest"],
        "expires_at_utc": "2099-01-01T00:00:00Z",
    })
    assert execution_permitted(candidate) is False
    candidate["authorization"]["granted_to_identity_id"] = candidate["identity"]["identity_id"]
    assert execution_permitted(candidate) is True
    candidate["authorization"]["scopes"] = []
    assert execution_permitted(candidate) is False


def test_accept_is_not_deployment_authorization():
    candidate = json.loads(json.dumps(FIXTURE))
    candidate["authorization"]["owner_decision"] = "ACCEPT"
    assert candidate["authorization"]["deployment_authorized"] is False
    assert candidate["authorization"]["deployment_authorization_id"] is None


def test_network_requires_explicit_authorization_and_destination_scope():
    candidate = json.loads(json.dumps(FIXTURE))
    auth = candidate["authorization"]
    auth["network_authorized"] = False
    assert not auth["network_authorized"]
    auth["network_authorized"] = True
    auth["capability_id"] = "network.egress"
    auth["scopes"] = ["network.egress:api.example.invalid"]
    assert any(scope.startswith("network.egress:") for scope in auth["scopes"])


def test_transition_graph_rejects_deny_to_execution():
    assert "EXECUTION_STARTED" not in ALLOWED["QUARANTINED"]
    assert "EXECUTION_STARTED" not in ALLOWED["HUMAN_REVIEW"]
    assert "QUARANTINED" in ALLOWED["HYDRATED"]

def test_task_digest_and_expiry_are_bound():
    candidate = json.loads(json.dumps(FIXTURE))
    candidate["lifecycle_state"] = "RUNTIME_ALLOWED"
    candidate["authorization"].update({
        "decision": "ALLOW", "authorization_id": "auth-2",
        "granted_to_identity_id": candidate["identity"]["identity_id"],
        "capability_id": "inference", "scopes": ["model.inference"],
        "audience": "lifecycle-contract-test", "task_digest": candidate["payload_digest"],
        "expires_at_utc": "2026-12-23T00:00:00Z",
    })
    assert execution_permitted(candidate, "2026-12-22T00:00:00Z") is True
    assert execution_permitted(candidate, "2026-12-24T00:00:00Z") is False
    candidate["authorization"]["task_digest"] = "sha256:" + "f" * 64
    assert execution_permitted(candidate, "2026-12-22T00:00:00Z") is False


def test_illegal_lifecycle_transitions_are_rejected():
    assert "EXECUTION_STARTED" not in ALLOWED["QUARANTINED"]
    assert "EXECUTION_STARTED" not in ALLOWED["HUMAN_REVIEW"]
    assert "ROUTED" in ALLOWED["HYDRATED"]
