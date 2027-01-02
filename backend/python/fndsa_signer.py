"""FN-DSA-1024 signer (Falcon submission, FIPS 206 pending).

HARD FLAG: FIPS 206 is unpublished as of Dec 2026 (NIST IR 8547).
This module signs with the Falcon-1024 submission via tectonic-bedrock-python.
Keys and signatures here are PRE-STANDARD — they will not be guaranteed to
interoperate with the final FIPS 206 encoding. Every event is labeled
PRE_STANDARD in the SCAR log so an auditor can distinguish them from
ML-DSA-87 (FIPS 204, finalized) receipts.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

try:
    import bedrock_python as bedrock
    _FALCON_AVAILABLE = True
except ImportError:
    _FALCON_AVAILABLE = False

SCAR_LOG_PATH = Path(__file__).resolve().parents[2] / "scar" / "SCAR-RECEIPTS.log"


class Fndsa1024Signer:
    """Falcon-1024 / FN-DSA-1024. NIST Category 5. Pre-standard."""

    def __init__(self):
        if not _FALCON_AVAILABLE:
            raise ImportError(
                "tectonic-bedrock-python not installed — "
                "FN-DSA-1024 unavailable. pip install tectonic-bedrock-python"
            )
        self.scheme = bedrock.FalconScheme.dsa_1024()
        vk, sk = self.scheme.keypair()
        self.vk, self.sk = vk, sk
        self._append_scar(
            {
                "event": "FNDSA1024_KEYGEN",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "algorithm": "FN-DSA-1024 (Falcon submission)",
                "fips_206_status": "UNPUBLISHED — PRE_STANDARD",
                "nist_category": 5,
                "public_key_bytes": 1793,
                "signature_bytes": 1280,
                "status": "KEY_GENERATED_PRE_STANDARD",
            }
        )

    def sign(self, message: bytes) -> dict:
        sig = self.scheme.sign(self.sk, message)
        entry = {
            "event": "FNDSA1024_SIGN",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "algorithm": "FN-DSA-1024 (Falcon submission)",
            "fips_206_status": "PRE_STANDARD",
            "message_sha512": __import__("hashlib").sha512(message).hexdigest(),
            "signature_hex": sig.hex() if hasattr(sig, "hex") else str(sig),
            "status": "SIGNED_PRE_STANDARD",
        }
        self._append_scar(entry)
        return {
            "algorithm": "FN-DSA-1024",
            "fips_206_status": "PRE_STANDARD",
            "signature": entry["signature_hex"],
            "message_sha512": entry["message_sha512"],
            "public_key_bytes": 1793,
            "signature_bytes": 1280,
        }

    def _append_scar(self, entry: dict) -> None:
        SCAR_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with SCAR_LOG_PATH.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")
            f.flush()


if _FALCON_AVAILABLE:
    signer = Fndsa1024Signer()
else:
    signer = None
