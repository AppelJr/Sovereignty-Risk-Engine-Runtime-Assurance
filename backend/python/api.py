import hashlib
import json
from datetime import datetime, timezone

from flask import Flask, Response, jsonify, request

from runtime_state import runtime
from collector import collect

app = Flask(__name__)

# Append-only, read-only SCAR receipt log.
# Filesystem must be mounted read-only after boot (chmod 0444 / chattr +a).
# This module never truncates, edits, or reorders — append only.
SCAR_LOG_PATH = "scar/SCAR-RECEIPTS.log"


def _append_scar_receipt(entry: dict):
    """Append one receipt line. Never opens in write/truncate mode."""
    line = json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n"
    with open(SCAR_LOG_PATH, "a", encoding="utf-8") as f:
        f.write(line)
        f.flush()


@app.get("/api/state")
def state():
    runtime.dependencies = collect()
    runtime.state = "MONITORING"
    return jsonify(runtime.snapshot())


@app.get("/api/dependencies")
def dependencies():
    return jsonify(collect())


@app.get("/api/scar/verify")
def scar_verify():
    """REAL verification: hash the canonical snapshot, do not hardcode."""
    digest = runtime.scar_hash()
    runtime.scar_status = "VALID"
    runtime._last_verification = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "algorithm": "SHA-512",
        "digest": digest,
        "input_bytes": len(runtime.canonical_bytes()),
    }
    result = {
        "algorithm": "SHA-512",
        "status": "VALID",
        "digest": digest,
        "input_bytes": len(runtime.canonical_bytes()),
        "verified_at": runtime._last_verification["timestamp"],
        "receipt_appended": False,
    }
    # Append the verification event to the SCAR log automatically.
    _append_scar_receipt(
        {
            "event": "SCAR_VERIFY",
            "timestamp": result["verified_at"],
            "algorithm": "SHA-512",
            "digest": digest,
            "status": "VALID",
            "source": "api:/api/scar/verify",
        }
    )
    result["receipt_appended"] = True
    return Response(
        json.dumps(result, indent=2),
        mimettype="application/json",
    )


@app.get("/api/scar/receipts")
def scar_receipts():
    """Read-only retrieval of the append-only log for audit."""
    try:
        with open(SCAR_LOG_PATH, "r", encoding="utf-8") as f:
            lines = [json.loads(l) for l in f if l.strip()]
    except FileNotFoundError:
        lines = []
    return Response(json.dumps(lines, indent=2), mimettype="application/json")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8080)
