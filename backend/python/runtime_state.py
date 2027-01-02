from datetime import datetime, timezone
import hashlib
import json

class RuntimeState:
    def __init__(self):
        self.state = "STARTING"
        self.dependencies = []
        self.scar_status = "UNVERIFIED"
        self._last_verification = None

    def snapshot(self):
        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "system": {"state": self.state, "status": "ACTIVE"},
            "scar": {"algorithm": "SHA-512", "status": self.scar_status},
            "dependencies": self.dependencies,
        }

    def canonical_bytes(self):
        """Deterministic serialization for hashing — sort keys, no whitespace."""
        snap = self.snapshot()
        # Exclude volatile timestamp from the hash input so repeated
        # verifies of the same logical state produce the same digest.
        snap_for_hash = {k: v for k, v in snap.items() if k != "timestamp"}
        return json.dumps(snap_for_hash, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def scar_hash(self):
        return hashlib.sha512(self.canonical_bytes()).hexdigest()

runtime = RuntimeState()
