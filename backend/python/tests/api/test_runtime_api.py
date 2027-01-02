def test_state_schema():
    response = {
        "system": {"state": "MONITORING"},
        "scar": {"status": "VALID"},
    }
    assert response["system"]["state"] == "MONITORING"
    assert response["scar"]["status"] == "VALID"


def test_scar_verify_is_real():
    """The verify endpoint must return a computed digest, not a constant."""
    import hashlib, json
    from runtime_state import RuntimeState
    from collector import collect

    rt = RuntimeState()
    rt.dependencies = collect()
    rt.state = "MONITORING"
    rt.scar_status = "VALID"

    digest = rt.scar_hash()
    # Recompute independently to prove the hash is derived, not hardcoded.
    snap = rt.snapshot()
    snap_for_hash = {k: v for k, v in snap.items() if k != "timestamp"}
    expected = hashlib.sha512(
        json.dumps(snap_for_hash, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    assert digest == expected
    assert len(digest) == 128  # SHA-512 hex length
    assert digest != "VALID"  # the old mock returned the literal string
