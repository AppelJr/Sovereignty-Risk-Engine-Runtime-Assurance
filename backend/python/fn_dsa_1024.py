"""FN-DSA-1024 signature profile (Falcon-1024, FIPS 206 pending).

STATUS: EXPERIMENTAL — NOT production-qualified.
FIPS 206 is unpublished as of December 2026 (NIST IR 8547).
This module implements the Falcon-1024 submission via bedrock-python,
NOT a finalized FIPS 206 implementation. Keys and signatures produced
here MUST NOT be labeled FN-DSA-compliant until:
  1. FIPS 206 is published.
  2. Known-answer tests (KATs) pass against the official test vectors.
  3. Implementation provenance is recorded and dual-signed.

This profile is SEPARATE from ML-DSA-87. No silent fallback.
Profile mismatch or missing primitive = verification FAILURE.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

# Provenance: library, version, algorithm source.
PROVENANCE = {
    "library": "bedrock-python",
    "scheme_factory": "FalconScheme.dsa_1024",
    "algorithm_label": "FN-DSA-1024 (Falcon-1024 submission, FIPS 206 PENDING)",
    "nist_category": 5,
    "public_key_bytes": 1793,
    "private_key_bytes": 2305,
    "signature_bytes": 1280,
    "fips_206_published": False,
    "kat_validated": False,
    "production_pass": False,
}

SCAR_LOG_PATH = Path(__file__).resolve().parents[2] / "scar" / "SCAR-RECEIPTS.log"


class FnDsa1024Signer:
    """Separate FN-DSA-1024 profile. Never substitutes for ML-DSA-87."""

    def __init__(self):
        try:
            import bedrock_python as bedrock
            self._scheme = bedrock.FalconScheme.dsa_1024()
            self._available = True
        except ImportError:
            self._scheme = None
            self._available = False
        self._append_scar(
            {
                "event": "FNDSA1024_PROFILE_INIT",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "profile": "FN-DSA-1024",
                "provenance": PROVENANCE,
                "primitive_available": self._available,
                "status": "EXPERIMENTAL_NOT_PRODUCTION_QUALIFIED",
            }
        )

    def keygen(self) -> dict:
        if not self._available:
            raise RuntimeError("FN-DSA-1024 primitive unavailable — verification FAILURE, no fallback")
        vk, sk = self._scheme.keypair()
        entry = {
            "event": "FNDSA1024_KEYGEN",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "profile": "FN-DSA-1024",
            "provenance": PROVENANCE,
            "public_key_hex": vk.hex() if isinstance(vk, (bytes, bytearray)) else str(vk),
            "status": "KEY_GENERATED_EXPERIMENTAL",
        }
        self._append_scar(entry)
        return {"public_key": entry["public_key_hex"], "provenance": PROVENANCE}

    def sign(self, message: bytes) -> dict:
        if not self._available:
            raise RuntimeError("FN-DSA-1024 primitive unavailable — verification FAILURE, no fallback")
        # KAT gate: refuse to sign if KATs have not been validated.
        if not PROVENANCE["kat_validated"]:
            raise RuntimeError(
                "FN-DSA-1024 KAT validation NOT RUN — signing refused. "
                "Production PASS requires KAT validation."
            )
        sig = self._scheme.sign(message)  # placeholder API — replace with real bedrock call
        entry = {
            "event": "FNDSA1024_SIGN",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "profile": "FN-DSA-1024",
            "provenance": PROVENANCE,
            "message_sha512": hashlib.sha512(message).hexdigest(),
            "signature_hex": sig.hex() if isinstance(sig, (bytes, bytearray)) else str(sig),
            "status": "SIGNED_EXPERIMENTAL_UNQUALIFIED",
        }
        self._append_scar(entry)
        return entry

    def verify(self, signature: bytes, message: bytes, public_key: bytes) -> bool:
        """Strict: any failure = False. No fallback to ML-DSA."""
        if not self._available:
            return False
        try:
            return bool(self._scheme.verify(signature, message, public_key))
        except Exception:
            return False

    def _append_scar(self, entry: dict) -> None:
        SCAR_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with SCAR_LOG_PATH.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")
            f.flush()


fn_dsa_1024 = FnDsa1024Signer()
