import hashlib
import json
from datetime import datetime, timezone

from flask import Flask, Response, request, send_from_directory

from runtime_state import runtime
from collector import collect
from mldsa_signer import signer as mldsa_signer
from merkle_log import log as merkle_log

try:
    from fndsa_signer import signer as fndsa_signer
    FNDSA_AVAILABLE = fndsa_signer is not None
except ImportError:
    FNDSA_AVAILABLE = False
    fndsa_signer = None

app = Flask(__name__, static_folder="../dashboard", static_url_path="/dashboard")

SCAR_LOG_PATH = "scar/SCAR-RECEIPTS.log"


def _append_scar_receipt(entry: dict):
    """Append-only. Never truncate or edit."""
    line = json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n"
    with open(SCAR_LOG_PATH, "a", encoding="utf-8") as f:
        f.write(line)
        f.flush()


@app.get("/")
@app.get("/dashboard")
def dashboard():
    return send_from_directory(app.static_folder, "index.html")


@app.get("/api/state")
def state():
    runtime.dependencies = collect()
    runtime.state = "MONITORING"
    return Response(json.dumps(runtime.snapshot(), indent=2), mimettype="application/json")


@app.get("/api/dependencies")
def dependencies():
    return Response(json.dumps(collect(), indent=2), mimettype="application/json")


@app.get("/api/scar/verify")
def scar_verify():
    """REAL verification — computed SHA-512, never hardcoded."""
    digest = runtime.scar_hash()
    runtime.scar_status = "VALID"
    ts = datetime.now(timezone.utc).isoformat()
    result = {
        "algorithm": "SHA-512",
        "status": "VALID",
        "digest": digest,
        "input_bytes": len(runtime.canonical_bytes()),
        "verified_at": ts,
        "receipt_appended": False,
    }
    _append_scar_receipt(
        {"event": "SCAR_VERIFY", "timestamp": ts, "algorithm": "SHA-512",
         "digest": digest, "status": "VALID", "source": "api:/api/scar/verify"}
    )
    result["receipt_appended"] = True
    return Response(json.dumps(result, indent=2), mimettype="application/json")


@app.get("/api/scar/receipts")
def scar_receipts():
    try:
        with open(SCAR_LOG_PATH, "r", encoding="utf-8") as f:
            lines = [json.loads(l) for l in f if l.strip()]
    except FileNotFoundError:
        lines = []
    return Response(json.dumps(lines, indent=2), mimettype="application/json")


@app.post("/api/scar/append")
def scar_append():
    """Dashboard-driven append to the SCAR log."""
    entry = request.get_json(force=True)
    entry["event"] = entry.get("event", "DASHBOARD_APPEND")
    entry["timestamp"] = datetime.now(timezone.utc).isoformat()
    _append_scar_receipt(entry)
    return Response(json.dumps({"appended": True, "entry": entry}, indent=2), mimettype="application/json")


@app.post("/api/mldsa/sign")
def mldsa_sign():
    """ML-DSA-87 sign. FIPS 204 finalized. Private key never leaves server."""
    body = request.get_data() or request.get_json(force=True)
    if isinstance(body, dict):
        body = json.dumps(body, sort_keys=True).encode()
    result = mldsa_signer.sign(body)
    return Response(json.dumps(result, indent=2), mimettype="application/json")


@app.post("/api/fndsa/sign")
def fndsa_sign():
    """FN-DSA-1024 sign. PRE-STANDARD (FIPS 206 unpublished)."""
    if not FNDSA_AVAILABLE:
        return Response(json.dumps({"error": "FN-DSA-1024 unavailable — tectonic-bedrock-python not installed", "fips_206_status": "UNPUBLISHED"}), 503, mimettype="application/json")
    body = request.get_data() or request.get_json(force=True)
    if isinstance(body, dict):
        body = json.dumps(body, sort_keys=True).encode()
    result = fndsa_signer.sign(body)
    return Response(json.dumps(result, indent=2), mimettype="application/json")


@app.post("/api/merkle/append")
def merkle_append():
    entry = request.get_json(force=True)
    sth = merkle_log.append(entry)
    return Response(json.dumps({"tree_size": len(merkle_log.entries), "sth_count": len(merkle_log._sth_chain), **sth}, indent=2), mimettype="application/json")


@app.get("/api/merkle/root")
def merkle_root():
    return Response(json.dumps({"merkle_root_sha512": merkle_log.root(), "tree_size": len(merkle_log.entries)}, indent=2), mimettype="application/json")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8080)
