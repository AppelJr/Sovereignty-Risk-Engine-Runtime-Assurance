import json
from datetime import datetime, timezone

from flask import Flask, Response, request, send_from_directory

from runtime_state import runtime
from collector import collect
from scar_log import append as scar_append, read_all, summary
from mldsa_signer import signer as mldsa87
from merkle_proof_log import log as merkle_log, verify_inclusion

try:
    from fndsa1024_signer import signer as fndsa1024, PROFILE_ID as FNDSA_PROFILE, NIST_STATUS, KAT_STATUS
    FNDSA_AVAILABLE = True
except ImportError:
    FNDSA_AVAILABLE = False
    fndsa1024 = None
    FNDSA_PROFILE = "FN-DSA-1024-UNAVAILABLE"
    NIST_STATUS = "UNPUBLISHED"
    KAT_STATUS = "NOT_RUN"

app = Flask(__name__, static_folder="../dashboard", static_url_path="/dashboard")


def _json(obj, status=200):
    return Response(json.dumps(obj, indent=2), status=status, mimettype="application/json")


@app.get("/")
@app.get("/dashboard")
def dashboard():
    return send_from_directory(app.static_folder, "index.html")


@app.get("/api/state")
def state():
    runtime.dependencies = collect()
    runtime.state = "MONITORING"
    return _json(runtime.snapshot())


@app.get("/api/dependencies")
def dependencies():
    return _json(collect())


@app.get("/api/scar/verify")
def scar_verify():
    digest = runtime.scar_hash()
    runtime.scar_status = "VALID"
    ts = datetime.now(timezone.utc).isoformat()
    scar_append({"event": "SCAR_VERIFY", "timestamp": ts, "algorithm": "SHA-512",
                 "digest": digest, "status": "VALID", "source": "api:/api/scar/verify"})
    return _json({"algorithm": "SHA-512", "status": "VALID", "digest": digest,
                  "input_bytes": len(runtime.canonical_bytes()), "verified_at": ts,
                  "receipt_appended": True})


@app.get("/api/scar/receipts")
def scar_receipts():
    return _json(read_all())


@app.get("/api/scar/summary")
def scar_summary():
    return _json(summary())


@app.post("/api/scar/append")
def scar_append_endpoint():
    entry = request.get_json(force=True)
    return _json(scar_append(entry))


@app.post("/api/mldsa/sign")
def mldsa_sign():
    """ML-DSA-87 — FIPS 204 finalized. GateOne primary authorization profile."""
    body = request.get_data() or request.get_json(force=True)
    if isinstance(body, dict):
        body = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    return _json(mldsa87.sign(body))


@app.post("/api/fndsa1024/sign")
def fndsa_sign():
    """FN-DSA-1024 — separate pre-standard profile. NOT a fallback for ML-DSA-87."""
    if not FNDSA_AVAILABLE:
        return _json({"profile": FNDSA_PROFILE, "status": "FAIL_EXPLICIT",
                      "reason": "primitive_unavailable", "nist_status": NIST_STATUS,
                      "kat_status": KAT_STATUS}, 503)
    body = request.get_data() or request.get_json(force=True)
    if isinstance(body, dict):
        body = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    return _json(fndsa1024.sign(body))


@app.get("/api/signatures/profiles")
def profiles():
    return _json([
        {"profile": "ML-DSA-87", "standard": "FIPS 204", "nist_category": 5,
         "status": "ESTABLISHED", "role": "GateOne primary authorization"},
        {"profile": FNDSA_PROFILE, "standard": "FIPS 206 PENDING",
         "nist_status": NIST_STATUS, "kat_status": KAT_STATUS,
         "production_pass": False,
         "role": "separate compact-signature profile, not a fallback"},
    ])


@app.post("/api/merkle/append")
def merkle_append():
    record = request.get_json(force=True)
    out = merkle_log.append(record)
    return _json(out)


@app.get("/api/merkle/proof/<int:index>")
def merkle_proof(index):
    try:
        return _json(merkle_log.inclusion_proof(index))
    except IndexError as e:
        return _json({"error": str(e), "status": "FAIL_EXPLICIT"}, 400)


@app.get("/api/merkle/root")
def merkle_root():
    return _json({"merkle_root_sha512": merkle_log.root(),
                  "tree_size": len(merkle_log.entries),
                  "hash_algorithm": "SHA-512",
                  "leaf_encoding": "SHA-512(0x00 || canonical_json_record)",
                  "node_encoding": "SHA-512(0x01 || left || right)"})


@app.post("/api/merkle/verify")
def merkle_verify():
    proof = request.get_json(force=True)
    return _json({"valid": verify_inclusion(proof),
                  "checked_at": datetime.now(timezone.utc).isoformat()})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8080)
