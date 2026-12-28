# Evidence Core

This crate provides a generic, durable, append-only evidence ledger.

## Hash contract

New event hashes use the default 256-bit BLAKE3 output:

```text
H_n = BLAKE3(
  "sovereignty-evidence-event-v1\\0"
  || canonical(sequence, event_type, payload)
  || H_(n-1)
)
```

Canonical event fields are encoded in this order:
1. Sequence as unsigned 64-bit big-endian.
2. Event type as unsigned 64-bit byte length followed by UTF-8 bytes.
3. Payload as unsigned 64-bit byte length followed by opaque bytes.
4. Previous digest as exactly 32 bytes.

The file format is versioned by the fixed `SOVLEDGER\\0\\x01` header. Records use a 32-bit big-endian body length and fixed-width, length-prefixed fields. The genesis event is sequence zero, has a zero previous digest, event type `GENESIS`, and a fixed version payload.

## Durability and recovery

- Every read/append obtains an OS-level exclusive lock file.
- Append re-reads and verifies the entire existing chain while holding the lock.
- Each record is appended, the ledger file is synced, and the parent directory is synced on Unix.
- New ledger and lock files are mode 0600 on Unix.
- Existing files with group/other permissions are rejected.
- Invalid headers, sequence gaps, duplicate genesis records, predecessor mismatches, hash mismatches, and truncated tails fail closed.
- No automatic truncation, repair, event deletion, or historical rewrite is performed.

## Security boundary

The ledger provides chain integrity and durable append behavior. It does **not** establish signer authenticity, owner identity, authorization, or encryption at rest. Callers must sanitize payloads and must not append prompts, credentials, private keys, or other sensitive content. Signature verification and protected key custody remain separate integration requirements.

The Harvard corpus crate preserves the historical SHA-256 corpus-manifest identity for compatibility. That digest is not used as the event-chain algorithm; event chaining in this crate is BLAKE3.
