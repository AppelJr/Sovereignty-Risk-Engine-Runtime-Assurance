"""ML-DSA-87 signing module (FIPS 204, NIST Category 5).

Uses fast-mldsa. Every signature event appends to the SCAR log.
The private key never leaves this module — the browser only ever
receives the public key and the signature, never the seed.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from fast_mldsa import MlDsa87

SCAR_LOG_PATH = Path(__file__).resolve().parents[2] / "scar" / "SCAR-RECEIPTS.log"


class Mldsa87Signer:
    """One signer instance = one keypair. Keygen on init."""

    def __init__(self):
        self.vk, self.sk = MlDsa87.key_gen()
        self._append_scar(
            {
                "event": "MLDSA87_KEYGEN",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "algorithm": "ML-DSA-87",
                "nist_category": 5,
                "public_key_hex": self.vk.hex() if hasattr(self.vk, "hex") else str(self.vk),
                "status": "KEY_GENERATED",
            }
        )

    def sign(self, message: bytes, context: bytes = b"") -> dict:
        """Sign and append receipt. Returns public key + signature, never the seed."""
        sig = self.sk.sign(message, context)
        entry = {
            "event": "MLDSA87_SIGN",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "algorithm": "ML-DSA-87",
            "message_sha512": __import__("hashlib").sha512(message).hexdigest(),
            "signature_hex": sig.hex() if hasattr(sig, "hex") else str(sig),
            "public_key_hex": self.vk.hex() if hasattr(self.vk, "hex") else str(self.vk),
            "status": "SIGNED",
        }
        self._append_scar(entry)
        return {
            "algorithm": "ML-DSA-87",
            "public_key": entry["public_key_hex"],
            "signature": entry["signature_hex"],
            "message_sha512": entry["message_sha512"],
            "verified": self.vk.verify(sig, message, context),
        }

    def _append_scar(self, entry: dict) -> None:
        """Append-only. Never truncate, edit, or reorder."""
        SCAR_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with SCAR_LOG_PATH.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")
            f.flush()


# Module-level signer — one keypair per process.
signer = Mldsa87Signer()
