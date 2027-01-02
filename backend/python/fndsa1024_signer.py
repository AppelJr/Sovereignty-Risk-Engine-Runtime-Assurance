"""FN-DSA-1024 signature profile (Falcon-1024, FIPS 206 PENDING).

CRITICAL QUALIFICATION:
- FIPS 206 is NOT published as of December 2026 (NIST IR 8547).
- This module implements the Falcon-1024 submission parameters
  (1793 B public key, 2305 B private key, 1280 B signature)
  via the tectonic-bedrock-python bindings.
- Status is FN_DSA_1024_PRE_STANDARD. It is NOT labeled
  FN-DSA-compliant. Production PASS requires published KAT
  validation against the final FIPS 206 vectors.
- This is a SEPARATE profile from ML-DSA-87. No fallback between them.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

from scar_log import append as scar_append

PROFILE_ID = "FN-DSA-1024-PRE-STANDARD-v0.1"
NIST_STATUS = "FIPS_206_UNPUBLISHED"
KAT_STATUS = "NOT_RUN"


class FnDsa1024Signer:
    """Separate signing profile. Never silently substitutes for ML-DSA-87."""

    def __init__(self):
        try:
            import bedrock_python as bedrock

            self._scheme = bedrock.FalconScheme.dsa_1024()
            self._available = True
        except ImportError:
            self._scheme = None
            self._available = False
        self.vk = None
        self.sk = None
        if self._available:
            self.vk, self.sk = self._scheme.keypair()
            scar_append(
                {
                    "event": "FNDSA1024_KEYGEN",
                    "profile": PROFILE_ID,
                    "nist_status": NIST_STATUS,
                    "kat_status": KAT_STATUS,
                    "public_key_bytes": 1793,
                    "signature_bytes": 1280,
                    "implementation": "tectonic-bedrock-python FalconScheme.dsa_1024",
                    "status": "KEY_GENERATED_PRE_STANDARD",
                }
            )

    def sign(self, message: bytes) -> dict:
        if not self._available or self.sk is None:
            scar_append(
                {
                    "event": "FNDSA1024_SIGN_FAIL",
                    "profile": PROFILE_ID,
                    "reason": "PR Primitive_UNAVAILABLE",
                    "status": "FAIL_EXPLICIT",
                }
            )
            return {
                "profile": PROFILE_ID,
                "status": "FAIL_EXPLICIT",
                "reason": "primitive_unavailable",
            }
        sig = self._scheme.sign(self.sk, message)
        entry = {
            "event": "FNDSA1024_SIGN",
            "profile": PROFILE_ID,
            "nist_status": NIST_STATUS,
            "kat_status": KAT_STATUS,
            "message_sha512": hashlib.sha512(message).hexdigest(),
            "signature_hex": sig.hex() if hasattr(sig, "hex") else str(sig),
            "public_key_hex": self.vk.hex() if hasattr(self.vk, "hex") else str(self.vk),
            "implementation_provenance": "tectonic-bedrock-python@0.1.0 FalconScheme.dsa_1024",
            "status": "SIGNED_PRE_STANDARD_NOT_FIPS206_COMPLIANT",
        }
        scar_append(entry)
        return {
            "profile": PROFILE_ID,
            "algorithm": "FN-DSA-1024 (Falcon-1024, FIPS 206 pending)",
            "public_key": entry["public_key_hex"],
            "signature": entry["signature_hex"],
            "message_sha512": entry["message_sha512"],
            "nist_status": NIST_STATUS,
            "kat_status": KAT_STATUS,
            "production_pass": False,
            "verified": self._scheme.verify(self.vk, sig, message),
        }

    def verify(self, signature: bytes, message: bytes, public_key) -> bool:
        if not self._available:
            return False
        return self._scheme.verify(public_key, signature, message)


signer = FnDsa1024Signer()
