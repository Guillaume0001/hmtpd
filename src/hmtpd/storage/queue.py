"""Persistent SQLite-backed message queue with crash recovery."""

import json
import sqlite3
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class QueueItem:
    """A single queued message and its delivery envelope."""

    queue_id: str
    transfer_id: str
    sender: str
    recipients: tuple[str, ...]
    raw_message: bytes
    status: str
    attempts: int
    next_attempt_at: int
    created_at: int


class PersistentQueue:
    """Durable message queue backed by SQLite in WAL mode (EF-12.1, EF-12.4)."""

    def __init__(self, db_path: str | Path) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self._db_path, isolation_level=None)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=FULL;")
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS queue (
                queue_id TEXT PRIMARY KEY,
                transfer_id TEXT NOT NULL,
                sender TEXT NOT NULL,
                recipients_json TEXT NOT NULL,
                raw_message BLOB NOT NULL,
                status TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                next_attempt_at INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                last_error TEXT
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_queue_status_next ON queue(status, next_attempt_at)"
        )

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self._conn.close()

    def enqueue(
        self,
        sender: str,
        recipients: list[str] | tuple[str, ...],
        raw_message: bytes,
        transfer_id: str | None = None,
        now: int | None = None,
    ) -> str:
        """Persist a message in the queue before acknowledging (EF-12.1)."""
        queue_id = str(uuid.uuid4())
        tid = transfer_id or str(uuid.uuid4())
        ts = int(time.time()) if now is None else now
        recipients_json = json.dumps(list(recipients))

        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._conn.execute(
                """
                INSERT INTO queue (
                    queue_id, transfer_id, sender, recipients_json,
                    raw_message, status, attempts, next_attempt_at, created_at
                ) VALUES (?, ?, ?, ?, ?, 'pending', 0, ?, ?)
                """,
                (queue_id, tid, sender, recipients_json, raw_message, ts, ts),
            )
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise
        return queue_id

    def claim_next(self, now: int | None = None) -> QueueItem | None:
        """Atomically claim the next due pending item for processing."""
        ts = int(time.time()) if now is None else now
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            row = self._conn.execute(
                """
                SELECT queue_id, transfer_id, sender, recipients_json,
                       raw_message, status, attempts, next_attempt_at, created_at
                FROM queue
                WHERE status = 'pending' AND next_attempt_at <= ?
                ORDER BY next_attempt_at ASC, created_at ASC
                LIMIT 1
                """,
                (ts,),
            ).fetchone()
            if row is None:
                self._conn.execute("COMMIT")
                return None

            self._conn.execute(
                "UPDATE queue SET status = 'processing', attempts = attempts + 1 WHERE queue_id = ?",
                (row[0],),
            )
            self._conn.execute("COMMIT")
            return QueueItem(
                queue_id=row[0],
                transfer_id=row[1],
                sender=row[2],
                recipients=tuple(json.loads(row[3])),
                raw_message=bytes(row[4]),
                status="processing",
                attempts=row[6] + 1,
                next_attempt_at=row[7],
                created_at=row[8],
            )
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def mark_delivered(self, queue_id: str) -> None:
        """Mark a queued item as permanently delivered."""
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._conn.execute(
                "UPDATE queue SET status = 'delivered' WHERE queue_id = ?",
                (queue_id,),
            )
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def mark_retry(self, queue_id: str, next_attempt_at: int, error: str) -> None:
        """Return an item to pending state for a future retry."""
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._conn.execute(
                """
                UPDATE queue
                SET status = 'pending', next_attempt_at = ?, last_error = ?
                WHERE queue_id = ?
                """,
                (next_attempt_at, error, queue_id),
            )
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def mark_failed(self, queue_id: str, error: str) -> None:
        """Mark an item as permanently failed."""
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._conn.execute(
                "UPDATE queue SET status = 'failed', last_error = ? WHERE queue_id = ?",
                (error, queue_id),
            )
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def recover_in_flight(self) -> int:
        """Reset any 'processing' items back to 'pending' after an unclean shutdown (EF-12.4)."""
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            cur = self._conn.execute(
                "UPDATE queue SET status = 'pending' WHERE status = 'processing'"
            )
            count = cur.rowcount
            self._conn.execute("COMMIT")
            return count
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def get_status(self, queue_id: str) -> dict[str, Any] | None:
        """Return status metadata for a queue_id, or None if not found."""
        row = self._conn.execute(
            "SELECT queue_id, status, attempts, last_error FROM queue WHERE queue_id = ?",
            (queue_id,),
        ).fetchone()
        if row is None:
            return None
        return {
            "queue_id": row[0],
            "status": row[1],
            "attempts": row[2],
            "last_error": row[3],
        }
