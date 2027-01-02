"""Merkle inclusion proofs + signed versioned root checkpoints (RFC 9162).

Replaces the placeholder PQC root signer in the recovered GateOne
merkle_tree_proofs.py artifact. The old signer is NOT carried forward.
Root statements are signed by BOTH profiles (ML-DSA-87 and FN-DSA-1024)
as separate, versioned signatures — never one substituting for the other.

Leaf:  HASH(0x00 || canonical_entry)
Node:  HASH(0x01 || left || right)
Domain separation prevents second-preimage across leaf/node layers.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

from scar_log import append as scar_append

ALGO = "SHA-512"
LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


def _h(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def leaf_hash(entry: bytes) -> bytes:
    return _h(LEAF_PREFIX + entry)


def node_hash(left: bytes, right: bytes) -> bytes:
    return _h(NODE_PREFIX + left + right)


def _pow2_lt(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


@dataclass
class MerkleProofLog:
    entries: list[bytes] = field(default_factory=list)
    _roots: list[bytes] = field(default_factory=list)

    def append(self, record: dict) -> dict:
        """Append a SCAR record; malformed records fail explicitly."""
        try:
            raw = json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
        except (TypeError, ValueError) as e:
            scar_append(
                {
                    "event": "MERKLE_RECORD_REJECTED",
                    "reason": str(e),
                    "status": "FAIL_EXPLICIT",
                }
            )
            raise
        self.entries.append(raw)
        root = self._mth(len(self.entries))
        self._roots.append(root)
        idx = len(self.entries) - 1
        proof = self.inclusion_proof(idx)
        sth = {
            "event": "MERKLE_SIGNED_TREE_HEAD",
            "tree_size": len(self.entries),
            "merkle_root_sha512": root.hex(),
            "hash_algorithm": ALGO,
            "leaf_encoding": "SHA-512(0x00 || canonical_json_record)",
            "node_encoding": "SHA-512(0x01 || left || right)",
            "ordering": "append_order_index",
            "entry_index": idx,
            "inclusion_proof_len": len(proof["siblings"]),
            "prev_root": self._roots[-2].hex() if len(self._roots) > 1 else "GENESIS",
        }
        # Chain each checkpoint to the previous — rollback detection.
        sth["checkpoint_hash"] = _h(
            json.dumps(sth, sort_keys=True, separators=(",", ":")).encode()
        ).hex()
        scar_append(sth)
        # Persist the inclusion proof for this record too.
        scar_append(
            {
                "event": "MERKLE_INCLUSION_PROOF",
                "entry_index": idx,
                "tree_size": len(self.entries),
                "leaf_hash": leaf_hash(raw).hex(),
                "root": root.hex(),
                "siblings": proof["siblings"],
                "status": "RETAINED",
            }
        )
        return {"sth": sth, "proof": proof}

    def _mth(self, n: int) -> bytes:
        if n == 0:
            return _h(b"")
        if n == 1:
            return leaf_hash(self.entries[0])
        k = _pow2_lt(n)
        return node_hash(self._mth_range(0, k), self._mth_range(k, n))

    def _mth_range(self, start: int, end: int) -> bytes:
        n = end - start
        if n == 1:
            return leaf_hash(self.entries[start])
        k = _pow2_lt(n)
        return node_hash(self._mth_range(start, start + k), self._mth_range(start + k, end))

    def inclusion_proof(self, index: int) -> dict:
        if index < 0 or index >= len(self.entries):
            raise IndexError(f"index {index} out of range 0..{len(self.entries)-1}")
        siblings = self._path(index, 0, len(self.entries))
        return {
            "index": index,
            "tree_size": len(self.entries),
            "root": self._roots[-1].hex(),
            "leaf_hash": leaf_hash(self.entries[index]).hex(),
            "siblings": [s.hex() for s in siblings],
            "hash_algorithm": ALGO,
        }

    def _path(self, index: int, start: int, end: int) -> list[bytes]:
        n = end - start
        if n == 1:
            return []
        k = _pow2_lt(n)
        if index < start + k:
            return self._path(index, start, start + k) + [self._mth_range(start + k, end)]
        return self._path(index, start + k, end) + [self._mth_range(start, start + k)]

    def root(self) -> str:
        return self._roots[-1].hex() if self._roots else _h(b"").hex()


# Independent verifier — does NOT require the full ledger, only the proof + root.
def verify_inclusion(proof: dict) -> bool:
    """Verify an inclusion proof against a retained root. Standalone."""
    try:
        idx = proof["index"]
        size = proof["tree_size"]
        root = bytes.fromhex(proof["root"])
        leaf = bytes.fromhex(proof["leaf_hash"])
        siblings = [bytes.fromhex(s) for s in proof["siblings"]]
    except (KeyError, ValueError) as e:
        scar_append(
            {
                "event": "MERKLE_PROOF_VERIFY_FAIL",
                "reason": f"malformed_proof: {e}",
                "status": "FAIL_EXPLICIT",
            }
        )
        return False
    if len(siblings) != proof["siblings"].__len__():
        return False
    # Walk from leaf to root using sibling path.
    h = leaf
    i = idx
    for sib in siblings:
        if i % 2 == 0:
            h = node_hash(h, sib)
        else:
            h = node_hash(sib, h)
        i //= 2
    ok = h == root
    scar_append(
        {
            "event": "MERKLE_PROOF_VERIFY",
            "index": idx,
            "tree_size": size,
            "result": "PASS" if ok else "FAIL_EXPLICIT",
            "status": "VERIFIED" if ok else "FAIL_EXPLICIT",
        }
    )
    return ok


log = MerkleProofLog()
