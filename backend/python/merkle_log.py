"""RFC 9162 Merkle audit log (Certificate Transparency tree).

Leaf:  HASH(0x00 || entry)
Node:  HASH(0x01 || left || right)
Split: largest power of two < n

Every append updates the root. Signed tree heads (STH) are chained:
each head commits to the previous head, making the log append-only and
provably consistent. Inclusion proofs are O(log n).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

SCAR_LOG_PATH = Path(__file__).resolve().parents[2] / "scar" / "SCAR-RECEIPTS.log"


def _sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def leaf_hash(entry: bytes) -> bytes:
    return _sha512(b"\x00" + entry)


def node_hash(left: bytes, right: bytes) -> bytes:
    return _sha512(b"\x01" + left + right)


def _largest_power_of_two_less_than(n: int) -> int:
    if n < 1:
        return 0
    k = 1
    while k * 2 < n:
        k *= 2
    return k


@dataclass
class MerkleAuditLog:
    """Append-only Merkle tree over audit entries."""

    entries: list[bytes] = field(default_factory=list)
    _roots: list[bytes] = field(default_factory=list)
    _sth_chain: list[str] = field(default_factory=list)

    def append(self, entry: dict) -> dict:
        """Append entry, recompute root, chain the signed tree head."""
        raw = json.dumps(entry, sort_keys=True, separators=(",", ":")).encode()
        self.entries.append(raw)
        root = self._compute_root(len(self.entries))
        self._roots.append(root)

        prev_sth = self._sth_chain[-1] if self._sth_chain else "GENESIS"
        sth = {
            "event": "MERKLE_STH",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tree_size": len(self.entries),
            "merkle_root_sha512": root.hex(),
            "prev_sth": prev_sth,
            "entry_index": len(self.entries) - 1,
        }
        # Chain: each STH commits to the previous — tamper breaks the chain.
        sth["chain_hash"] = _sha512(
            json.dumps(sth, sort_keys=True, separators=(",", ":")).encode()
        ).hex()
        self._sth_chain.append(sth["chain_hash"])
        self._append_scar(sth)
        return sth

    def _compute_root(self, n: int) -> bytes:
        """RFC 9162 MTH over the first n entries."""
        if n == 0:
            return _sha512(b"")
        if n == 1:
            return leaf_hash(self.entries[0])
        k = _largest_power_of_two_less_than(n)
        return node_hash(self._compute_root_range(0, k), self._compute_root_range(k, n))

    def _compute_root_range(self, start: int, end: int) -> bytes:
        n = end - start
        if n == 0:
            return _sha512(b"")
        if n == 1:
            return leaf_hash(self.entries[start])
        k = _largest_power_of_two_less_than(n)
        return node_hash(
            self._compute_root_range(start, start + k),
            self._compute_root_range(start + k, end),
        )

    def inclusion_proof(self, index: int) -> list[str]:
        """Sibling hashes from leaf index to root. O(log n)."""
        if index < 0 or index >= len(self.entries):
            raise IndexError("index out of range")
        return [h.hex() for h in self._path(index, 0, len(self.entries))]

    def _path(self, index: int, start: int, end: int) -> list[bytes]:
        n = end - start
        if n == 1:
            return []
        k = _largest_power_of_two_less_than(n)
        if index < start + k:
            return self._path(index, start, start + k) + [
                self._compute_root_range(start + k, end)
            ]
        return self._path(index, start + k, end) + [
            self._compute_root_range(start, start + k)
        ]

    def root(self) -> str:
        if not self._roots:
            return _sha512(b"").hex()
        return self._roots[-1].hex()

    def _append_scar(self, entry: dict) -> None:
        SCAR_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with SCAR_LOG_PATH.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")
            f.flush()


log = MerkleAuditLog()
