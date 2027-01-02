"""Unified SCAR receipt log — single append-only destination for ALL proofs.

Every component writes here: SHA-512 verifies, ML-DSA-87 signs,
FN-DSA-1024 signs, Merkle STHs, inclusion proofs, keygen events,
dashboard actions. One file, one path, organized by event type.

Failure behavior: missing file is created on first append.
Malformed records on read are reported as ERROR entries, never skipped.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCAR_LOG_PATH = Path(__file__).resolve().parents[2] / "scar" / "SCAR-RECEIPTS.log"


def append(entry: dict[str, Any]) -> dict[str, Any]:
    """Append one record. Append mode only — never truncate or rewrite."""
    if "timestamp" not in entry:
        entry["timestamp"] = datetime.now(timezone.utc).isoformat()
    if "event" not in entry:
        raise ValueError("SCAR entry missing required 'event' field")
    SCAR_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n"
    with SCAR_LOG_PATH.open("a", encoding="utf-8") as f:
        f.write(line)
        f.flush()
    return entry


def read_all() -> list[dict[str, Any]]:
    """Read the full log. Malformed lines become explicit ERROR records."""
    if not SCAR_LOG_PATH.exists():
        return []
    out: list[dict[str, Any]] = []
    for i, line in enumerate(SCAR_LOG_PATH.read_text(encoding="utf-8").splitlines()):
        if not line.strip():
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError as e:
            out.append(
                {
                    "event": "SCAR_MALFORMED_RECORD",
                    "line_number": i + 1,
                    "error": str(e),
                    "raw": line[:200],
                    "status": "FAIL_EXPLICIT",
                }
            )
    return out


def by_event(event: str) -> list[dict[str, Any]]:
    return [r for r in read_all() if r.get("event") == event]


def summary() -> dict[str, Any]:
    records = read_all()
    counts: dict[str, int] = {}
    for r in records:
        ev = r.get("event", "UNKNOWN")
        counts[ev] = counts.get(ev, 0) + 1
    return {
        "total_records": len(records),
        "path": str(SCAR_LOG_PATH),
        "event_counts": counts,
        "malformed": counts.get("SCAR_MALFORMED_RECORD", 0),
    }
