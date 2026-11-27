"""Persistent idempotency store for HMTP transfer requests (EF-4.1 to EF-4.4)."""

import hashlib
import json
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from hmtpd.protocol.errors import HmtpProtocolError


@dataclass(frozen=True)
class IdempotencyResult:
    """Result of checking or starting a transfer in the idempotency store."""

    is_duplicate: bool
    stored_response: dict[str, Any] | None = None


def hash_transfer_content(body: bytes) -> str:
    """Compute a deterministic SHA-256 hex digest of the transfer payload."""
    return hashlib.sha256(body).hexdigest()


class IdempotencyStore:
    """SQLite-backed idempotency store keyed by (sender_domain, transfer_id)."""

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
            CREATE TABLE IF NOT EXISTS idempotency (
                sender_domain TEXT NOT NULL,
                transfer_id TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                status TEXT NOT NULL,
                response_json TEXT,
                created_at INTEGER NOT NULL,
                PRIMARY KEY (sender_domain, transfer_id)
            )
            """
        )

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self._conn.close()

    def begin_transfer(
        self,
        sender_domain: str,
        transfer_id: str,
        content_hash: str,
        now: int | None = None,
    ) -> IdempotencyResult:
        """Register a new transfer or return/reject a duplicate (EF-4.2, EF-4.3)."""
        ts = int(time.time()) if now is None else now
        domain = sender_domain.lower()

        self._conn.execute("BEGIN IMMEDIATE")
        try:
            row = self._conn.execute(
                """
                SELECT content_hash, status, response_json
                FROM idempotency
                WHERE sender_domain = ? AND transfer_id = ?
                """,
                (domain, transfer_id),
            ).fetchone()

            if row is not None:
                existing_hash, status, response_json = row
                if existing_hash != content_hash:
                    self._conn.execute("ROLLBACK")
                    raise HmtpProtocolError(
                        "id-conflict",
                        "Transfer ID already used with different content.",
                    )
                if status == "in_progress":
                    self._conn.execute("ROLLBACK")
                    raise HmtpProtocolError(
                        "request-in-progress",
                        "Identical transfer request is currently in progress.",
                    )
                self._conn.execute("COMMIT")
                return IdempotencyResult(
                    is_duplicate=True,
                    stored_response=json.loads(response_json) if response_json else None,
                )

            self._conn.execute(
                """
                INSERT INTO idempotency (
                    sender_domain, transfer_id, content_hash, status, response_json, created_at
                ) VALUES (?, ?, ?, 'in_progress', NULL, ?)
                """,
                (domain, transfer_id, content_hash, ts),
            )
            self._conn.execute("COMMIT")
            return IdempotencyResult(is_duplicate=False)
        except HmtpProtocolError:
            raise
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def complete_transfer(
        self,
        sender_domain: str,
        transfer_id: str,
        response: dict[str, Any],
    ) -> None:
        """Store the final response for a completed transfer."""
        domain = sender_domain.lower()
        response_json = json.dumps(response)
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._conn.execute(
                """
                UPDATE idempotency
                SET status = 'completed', response_json = ?
                WHERE sender_domain = ? AND transfer_id = ?
                """,
                (response_json, domain, transfer_id),
            )
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise
