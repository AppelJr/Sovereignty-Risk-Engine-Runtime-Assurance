from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from threading import RLock
from typing import Any, Mapping

from .attribution import validate_scar_attribution
from .canonical import scar_hash, verify_scar_chain, verify_scar_event_hash


class SQLiteScarStore:
    def __init__(self, database_path: str | Path) -> None:
        self.database_path = str(database_path)
        self._lock = RLock()
        self._memory_connection: sqlite3.Connection | None = None
        self._initialize()

    def append(self, event: Mapping[str, Any]) -> dict[str, Any]:
        candidate = dict(event)
        transaction_id = candidate.get("transaction_id")
        scar_id = candidate.get("scar_id")
        if not isinstance(transaction_id, str) or not transaction_id:
            raise ValueError("SCAR event requires transaction_id")
        if not isinstance(scar_id, str) or not scar_id:
            raise ValueError("SCAR event requires scar_id")

        # New writes must carry all three independent attribution planes.
        # Existing historical rows remain immutable and verifiable.
        validate_scar_attribution(candidate)

        with self._lock, self._connect() as connection:
            previous = connection.execute("SELECT event_hash FROM scar_events WHERE transaction_id=? ORDER BY sequence DESC LIMIT 1", (transaction_id,)).fetchone()
            expected_previous = previous[0] if previous else None
            if candidate.get("previous_hash") != expected_previous:
                raise ValueError("SCAR previous_hash does not match transaction chain")
            candidate["previous_hash"] = expected_previous
            candidate.pop("evidence_hash", None)
            event_hash = scar_hash(candidate)
            candidate["evidence_hash"] = event_hash
            sequence = connection.execute("SELECT COALESCE(MAX(sequence),0)+1 FROM scar_events WHERE transaction_id=?", (transaction_id,)).fetchone()[0]
            connection.execute("INSERT INTO scar_events (scar_id,transaction_id,sequence,previous_hash,event_hash,event_json) VALUES (?,?,?,?,?,?)", (scar_id, transaction_id, sequence, expected_previous, event_hash, json.dumps(candidate, sort_keys=True, separators=(",", ":"), ensure_ascii=False)))
        return candidate

    def list_events(self, transaction_id: str) -> list[dict[str, Any]]:
        with self._lock, self._connect() as connection:
            rows = connection.execute("SELECT event_json FROM scar_events WHERE transaction_id=? ORDER BY sequence ASC", (transaction_id,)).fetchall()
        return [json.loads(row[0]) for row in rows]

    def verify_transaction(self, transaction_id: str) -> bool:
        previous = None
        for event in self.list_events(transaction_id):
            if not verify_scar_event_hash(event):
                return False
            if previous is not None and not verify_scar_chain(previous, event):
                return False
            if previous is None and event.get("previous_hash") is not None:
                return False
            previous = event
        return True

    def _initialize(self) -> None:
        with self._lock, self._connect() as connection:
            connection.execute("""CREATE TABLE IF NOT EXISTS scar_events (scar_id TEXT PRIMARY KEY,transaction_id TEXT NOT NULL,sequence INTEGER NOT NULL CHECK(sequence>0),previous_hash TEXT,event_hash TEXT NOT NULL CHECK(length(event_hash)>0),event_json TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,UNIQUE(transaction_id,sequence),UNIQUE(transaction_id,event_hash))""")
            connection.execute("CREATE TRIGGER IF NOT EXISTS scar_events_no_update BEFORE UPDATE ON scar_events BEGIN SELECT RAISE(ABORT,'SCAR events are append-only'); END")
            connection.execute("CREATE TRIGGER IF NOT EXISTS scar_events_no_delete BEFORE DELETE ON scar_events BEGIN SELECT RAISE(ABORT,'SCAR events are append-only'); END")

    def _connect(self) -> sqlite3.Connection:
        if self.database_path == ":memory:":
            if self._memory_connection is None:
                self._memory_connection = sqlite3.connect(":memory:", timeout=30, isolation_level="IMMEDIATE", check_same_thread=False)
                self._memory_connection.row_factory = sqlite3.Row
                self._memory_connection.execute("PRAGMA busy_timeout=30000")
            return self._memory_connection
        connection = sqlite3.connect(str(Path(self.database_path).expanduser()), timeout=30, isolation_level="IMMEDIATE")
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout=30000")
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA synchronous=FULL")
        return connection
