
"""SQLite-backed event storage for SentinelAgent.

Events are persisted as JSON and retrieved in publication order.
Completed events remain available for audit history.
Interrupted batches are returned to the pending queue on restart.
Event state transitions and lifecycle audit records are committed atomically.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from threading import RLock
from typing import Any, Callable


class PersistentEventStream:
    """Store events durably and support audited batch restoration."""

    def __init__(
        self,
        database_path: str | Path,
        clock: Callable[[], float] = time.time,
        audit_trail: Any = None,
        audit_event_factory: (
            Callable[[dict[str, Any]], dict[str, Any] | None] | None
        ) = None,
        analysis_audit_factory: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    ) -> None:
        self.database_path = str(database_path)
        self._clock = clock
        self._active_batches: dict[int, str] = {}
        self._audit_trail = audit_trail
        self._audit_event_factory = audit_event_factory
        self._analysis_audit_factory = analysis_audit_factory
        self._owns_connection = audit_trail is None
        # Share the audit lock whenever both components use one SQLite connection.
        self._connection_lock = (
            audit_trail._lock if audit_trail is not None else RLock()
        )

        if self.database_path != ":memory:":
            Path(self.database_path).parent.mkdir(
                parents=True, exist_ok=True
            )

        if audit_trail is not None:
            audit_path = str(audit_trail.database_path)

            if (
                Path(self.database_path).resolve()
                != Path(audit_path).resolve()
            ):
                raise ValueError(
                    "event stream and audit trail must use the same database"
                )

            self._connection = audit_trail._connection
        else:
            self._connection = sqlite3.connect(
                self.database_path,
                check_same_thread=False,
            )

        self._connection.row_factory = sqlite3.Row
        self._connection.execute("PRAGMA foreign_keys = ON")

        try:
            self._validate_existing_schema()
            self._create_tables()
            self._recover_in_flight_batches()
        except Exception:
            if self._owns_connection:
                self._connection.close()
            raise

    @contextmanager
    def _transaction(self):
        """Run database operations in an explicit SQLite transaction."""
        with self._connection_lock:
            self._connection.execute("BEGIN IMMEDIATE")

            try:
                yield
                self._connection.execute("COMMIT")
            except Exception:
                if self._connection.in_transaction:
                    try:
                        self._connection.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                raise

    def _record_lifecycle_in_transaction(
        self,
        event_type: str,
        batch_id: str,
        event_count: int,
        error_type: str | None = None,
    ) -> None:
        """Append a lifecycle record inside the caller's transaction."""
        if self._audit_trail is None:
            return

        audit_event = {
            "event_type": event_type,
            "batch_id": batch_id,
            "event_count": event_count,
        }

        if error_type is not None:
            audit_event["error_type"] = error_type

        self._audit_trail.record_in_transaction(
            self._connection,
            audit_event,
        )

    def _validate_existing_schema(self) -> None:
        """Reject an incompatible existing events table without modifying it."""
        row = self._connection.execute(
            """
            SELECT sql
            FROM sqlite_master
            WHERE type = 'table' AND name = 'events'
            """
        ).fetchone()

        if row is None:
            return

        schema_sql = row["sql"]
        if schema_sql is None or "'completed'" not in schema_sql.lower():
            raise RuntimeError(
                "incompatible database schema: events table must support "
                "the 'completed' status; back up the database and migrate "
                "its schema before reopening it"
            )

    def _create_tables(self) -> None:
        """Create required tables without running recovery operations."""
        with self._transaction():
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS events (
                    sequence_number INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_json TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending'
                        CHECK (
                            status IN (
                                'pending', 'in_flight', 'completed'
                            )
                        )
                )
                """
            )
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS batches (
                    batch_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL
                        CHECK (
                            status IN ('in_flight', 'acknowledged')
                        )
                )
                """
            )
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS batch_events (
                    batch_id TEXT NOT NULL,
                    sequence_number INTEGER NOT NULL UNIQUE,
                    PRIMARY KEY (batch_id, sequence_number),
                    FOREIGN KEY (batch_id)
                        REFERENCES batches(batch_id),
                    FOREIGN KEY (sequence_number)
                        REFERENCES events(sequence_number)
                )
                """
            )
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS event_receipts (
                    source TEXT NOT NULL,
                    receipt_id TEXT NOT NULL,
                    event_digest TEXT NOT NULL,
                    sequence_number INTEGER NOT NULL REFERENCES events(sequence_number),
                    PRIMARY KEY (source, receipt_id)
                )
                """
            )
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS kafka_quarantined_messages (
                    topic TEXT NOT NULL,
                    partition INTEGER NOT NULL,
                    offset INTEGER NOT NULL,
                    raw_key TEXT,
                    payload_sha256 TEXT NOT NULL,
                    category TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    dlq_topic TEXT,
                    quarantined_at TEXT NOT NULL,
                    raw_preview TEXT,
                    PRIMARY KEY (topic, partition, offset)
                )
                """
            )

    def _recover_in_flight_batches(self) -> None:
        """Restore interrupted batches and audit recovery atomically."""
        with self._transaction():
            interrupted_batches = self._connection.execute(
                """
                SELECT
                    batches.batch_id,
                    COUNT(events.sequence_number) AS event_count
                FROM batches
                JOIN batch_events USING (batch_id)
                JOIN events USING (sequence_number)
                WHERE batches.status = 'in_flight'
                  AND events.status = 'in_flight'
                GROUP BY batches.batch_id
                ORDER BY batches.batch_id
                """
            ).fetchall()

            self._connection.execute(
                """
                UPDATE events
                SET status = 'pending'
                WHERE status = 'in_flight'
                """
            )

            for row in interrupted_batches:
                self._record_lifecycle_in_transaction(
                    event_type="BATCH_RECOVERED",
                    batch_id=str(row["batch_id"]),
                    event_count=int(row["event_count"]),
                )

    def publish(
        self,
        event: Any,
        audit_event: dict[str, Any] | None = None,
        *,
        receipt: tuple[str, str] | None = None,
    ) -> int:
        """Persist an event and its required audit record atomically."""
        event_json = json.dumps(
            event,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=receipt is not None,
        )
        created_at = float(self._clock())
        event_digest = (
            hashlib.sha256(event_json.encode("utf-8")).hexdigest() if receipt else None
        )

        if audit_event is not None and self._audit_trail is None:
            raise ValueError(
                "audit_event requires a configured PersistentAuditTrail"
            )

        if audit_event is None and self._audit_event_factory is not None:
            audit_event = self._audit_event_factory(event)

        if audit_event is not None and self._audit_trail is None:
            raise ValueError(
                "audit_event requires a configured PersistentAuditTrail"
            )

        with self._transaction():
            if receipt is not None:
                previous = self._connection.execute(
                    "SELECT event_digest, sequence_number FROM event_receipts "
                    "WHERE source = ? AND receipt_id = ?",
                    receipt,
                ).fetchone()
                if previous is not None:
                    if previous["event_digest"] != event_digest:
                        raise ValueError("Event receipt conflicts with stored content")
                    return int(previous["sequence_number"])
            cursor = self._connection.execute(
                """
                INSERT INTO events (event_json, created_at)
                VALUES (?, ?)
                """,
                (event_json, created_at),
            )

            if audit_event is not None:
                self._audit_trail.record_in_transaction(
                    self._connection,
                    audit_event,
                )

            sequence_number = int(cursor.lastrowid)
            if receipt is not None:
                self._connection.execute(
                    "INSERT INTO event_receipts VALUES (?, ?, ?, ?)",
                    (*receipt, event_digest, sequence_number),
                )

        return sequence_number

    def mark_sequence_completed(self, sequence_number: int) -> None:
        """Mark a single handed-off pending event row completed."""
        if sequence_number <= 0:
            return
        with self._transaction():
            self._connection.execute(
                "UPDATE events SET status = 'completed' WHERE sequence_number = ? AND status = 'pending'",
                (sequence_number,),
            )

    def reconcile_completed_event_ids(self, completed_event_ids: set[str]) -> int:
        """Mark pending local stream rows completed if already completed by distributed workers."""
        if not completed_event_ids:
            return 0
        updated = 0
        with self._transaction():
            rows = self._connection.execute(
                "SELECT sequence_number, event_json FROM events WHERE status = 'pending'"
            ).fetchall()
            to_complete = []
            for row in rows:
                try:
                    ev = json.loads(row["event_json"])
                except Exception:
                    continue
                if isinstance(ev, dict) and ev.get("event_id") in completed_event_ids:
                    to_complete.append(int(row["sequence_number"]))
            if to_complete:
                placeholders = ", ".join("?" for _ in to_complete)
                cursor = self._connection.execute(
                    f"UPDATE events SET status = 'completed' WHERE sequence_number IN ({placeholders})",
                    to_complete,
                )
                updated = int(cursor.rowcount)
        return updated

    def has_quarantined_kafka_message(
        self,
        topic: str,
        partition: int,
        offset: int,
        payload_sha256: str | None = None,
    ) -> bool:
        """Return True if a Kafka message coordinate has already been quarantined."""
        with self._connection_lock:
            row = self._connection.execute(
                """
                SELECT payload_sha256 FROM kafka_quarantined_messages
                WHERE topic = ? AND partition = ? AND offset = ?
                """,
                (topic, partition, offset),
            ).fetchone()
            if row is None:
                return False
            if payload_sha256 is None:
                return True
            return str(row["payload_sha256"]) == payload_sha256

    def record_quarantined_kafka_message(
        self,
        *,
        topic: str,
        partition: int,
        offset: int,
        raw_key: str | None,
        payload_sha256: str,
        category: str,
        reason: str,
        dlq_topic: str | None,
        quarantined_at: str,
        raw_preview: str,
        audit_event: dict[str, Any] | None = None,
    ) -> bool:
        """Atomically record a quarantined Kafka message and optional audit event."""
        with self._transaction():
            existing = self._connection.execute(
                """
                SELECT payload_sha256 FROM kafka_quarantined_messages
                WHERE topic = ? AND partition = ? AND offset = ?
                """,
                (topic, partition, offset),
            ).fetchone()
            if existing is not None:
                return False
            self._connection.execute(
                """
                INSERT INTO kafka_quarantined_messages (
                    topic, partition, offset, raw_key, payload_sha256,
                    category, reason, dlq_topic, quarantined_at, raw_preview
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    topic,
                    partition,
                    offset,
                    raw_key,
                    payload_sha256,
                    category,
                    reason,
                    dlq_topic,
                    quarantined_at,
                    raw_preview,
                ),
            )
            if audit_event is not None and self._audit_trail is not None:
                self._audit_trail.record_in_transaction(
                    self._connection,
                    audit_event,
                )
        return True

    def list_quarantined_kafka_messages(self, *, limit: int = 50) -> list[dict[str, Any]]:
        """Return recent quarantined Kafka messages (metadata + safe preview only)."""
        with self._connection_lock:
            rows = self._connection.execute(
                """
                SELECT topic, partition, offset, raw_key, payload_sha256,
                       category, reason, dlq_topic, quarantined_at, raw_preview
                FROM kafka_quarantined_messages
                ORDER BY quarantined_at DESC, partition ASC, offset DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [
                {
                    "topic": str(row["topic"]),
                    "partition": int(row["partition"]),
                    "offset": int(row["offset"]),
                    "raw_key": row["raw_key"],
                    "payload_sha256": str(row["payload_sha256"]),
                    "category": str(row["category"]),
                    "reason": str(row["reason"]),
                    "dlq_topic": row["dlq_topic"],
                    "quarantined_at": str(row["quarantined_at"]),
                    "raw_preview": str(row["raw_preview"] or ""),
                }
                for row in rows
            ]

    def size(self) -> int:
        """Return the number of events waiting to be processed."""
        with self._connection_lock:
            row = self._connection.execute(
                """
                SELECT COUNT(*) AS event_count
                FROM events
                WHERE status = 'pending'
                """
            ).fetchone()
            return int(row["event_count"])

    def oldest_event_time(self) -> float | None:
        """Return the oldest pending event's arrival time."""
        with self._connection_lock:
            row = self._connection.execute(
                """
                SELECT created_at
                FROM events
                WHERE status = 'pending'
                ORDER BY sequence_number
                LIMIT 1
                """
            ).fetchone()

            return None if row is None else float(row["created_at"])

    def consume_batch(self, max_events: int) -> list[Any]:
        """Claim pending events in publication order."""
        if (
            not isinstance(max_events, int)
            or isinstance(max_events, bool)
            or max_events <= 0
        ):
            raise ValueError("max_events must be a positive integer")

        batch_id = str(uuid.uuid4())
        is_retry = False
        batch_rows: list[sqlite3.Row] = []

        with self._transaction():
            rows = self._connection.execute(
                """
                SELECT sequence_number, event_json
                FROM events
                WHERE status = 'pending'
                ORDER BY sequence_number
                LIMIT ?
                """,
                (max_events,),
            ).fetchall()

            if not rows:
                return []

            sequence_numbers = [
                int(row["sequence_number"]) for row in rows
            ]
            placeholders = ", ".join("?" for _ in sequence_numbers)

            linked_batches = self._connection.execute(
                f"""
                SELECT DISTINCT batch_events.batch_id, batches.status
                FROM batch_events
                JOIN batches USING (batch_id)
                WHERE batch_events.sequence_number IN ({placeholders})
                """,
                sequence_numbers,
            ).fetchall()

            if any(
                row["status"] != "in_flight"
                for row in linked_batches
            ):
                raise RuntimeError(
                    "Pending events are linked to a completed batch"
                )

            linked_batch_ids = [
                str(row["batch_id"]) for row in linked_batches
            ]

            if linked_batch_ids:
                # Retry the oldest existing batch before selecting events
                # belonging to other batches.
                existing_batch_row = self._connection.execute(
                    """
                    SELECT batch_events.batch_id
                    FROM batch_events
                    JOIN batches USING (batch_id)
                    WHERE batch_events.sequence_number IN (
                        SELECT sequence_number
                        FROM events
                        WHERE status = 'pending'
                        ORDER BY sequence_number
                        LIMIT ?
                    )
                    AND batches.status = 'in_flight'
                    ORDER BY (
                        SELECT MIN(sequence_number)
                        FROM batch_events AS existing_events
                        WHERE existing_events.batch_id =
                            batch_events.batch_id
                    )
                    LIMIT 1
                    """,
                    (max_events,),
                ).fetchone()

                existing_batch_id = str(
                    existing_batch_row["batch_id"]
                )

                existing_batch = self._connection.execute(
                    """
                    SELECT sequence_number
                    FROM batch_events
                    WHERE batch_id = ?
                    ORDER BY sequence_number
                    """,
                    (existing_batch_id,),
                ).fetchall()

                existing_sequence_numbers = [
                    int(row["sequence_number"])
                    for row in existing_batch
                ]

                selected_sequence_numbers = [
                    sequence_number
                    for sequence_number in existing_sequence_numbers
                    if sequence_number in sequence_numbers
                ][:max_events]

                remaining_sequence_numbers = [
                    sequence_number
                    for sequence_number in existing_sequence_numbers
                    if sequence_number not in selected_sequence_numbers
                ]

                if remaining_sequence_numbers:
                    remaining_batch_id = str(uuid.uuid4())

                    self._connection.execute(
                        """
                        INSERT INTO batches (batch_id, status)
                        VALUES (?, ?)
                        """,
                        (remaining_batch_id, "in_flight"),
                    )

                    for sequence_number in remaining_sequence_numbers:
                        self._connection.execute(
                            """
                            UPDATE batch_events
                            SET batch_id = ?
                            WHERE batch_id = ? AND sequence_number = ?
                            """,
                            (
                                remaining_batch_id,
                                existing_batch_id,
                                sequence_number,
                            ),
                        )

                    self._record_lifecycle_in_transaction(
                        event_type="BATCH_PROCESSING_STARTED",
                        batch_id=remaining_batch_id,
                        event_count=len(remaining_sequence_numbers),
                    )

                rows = [
                    row
                    for row in rows
                    if int(row["sequence_number"])
                    in selected_sequence_numbers
                ]
                sequence_numbers = selected_sequence_numbers
                batch_id = existing_batch_id
                is_retry = True

            if batch_id not in linked_batch_ids:
                for linked_batch_id in linked_batch_ids:
                    self._connection.execute(
                        "DELETE FROM batch_events WHERE batch_id = ?",
                        (linked_batch_id,),
                    )
                    self._connection.execute(
                        """
                        DELETE FROM batches
                        WHERE batch_id = ? AND status = 'in_flight'
                        """,
                        (linked_batch_id,),
                    )

                self._connection.execute(
                    "INSERT INTO batches (batch_id, status) VALUES (?, ?)",
                    (batch_id, "in_flight"),
                )

                for row in rows:
                    self._connection.execute(
                        """
                        INSERT INTO batch_events (batch_id, sequence_number)
                        VALUES (?, ?)
                        """,
                        (batch_id, row["sequence_number"]),
                    )

            for sequence_number in sequence_numbers:
                self._connection.execute(
                    """
                    UPDATE events
                    SET status = 'in_flight'
                    WHERE sequence_number = ?
                    """,
                    (sequence_number,),
                )

            self._record_lifecycle_in_transaction(
                event_type=(
                    "BATCH_PROCESSING_RETRIED"
                    if is_retry
                    else "BATCH_PROCESSING_STARTED"
                ),
                batch_id=batch_id,
                event_count=len(rows),
            )

            batch_rows = list(rows)

        batch = [
            json.loads(row["event_json"])
            for row in batch_rows
        ]
        self._active_batches[id(batch)] = batch_id
        return batch

    def batch_id_for(self, batch: list[Any]) -> str:
        """Return the stable identifier assigned to a consumed batch."""
        batch_id = self._active_batches.get(id(batch))
        if batch_id is None:
            raise ValueError(
                "Cannot identify a batch not consumed by this stream"
            )
        return batch_id

    def restore_batch(
        self,
        batch: list[Any],
        error_type: str | None = None,
    ) -> None:
        """Return an uncompleted batch to pending and audit its failure."""
        if not batch:
            return

        batch_id = self._active_batches.get(id(batch))
        if batch_id is None:
            raise ValueError(
                "Cannot restore a batch not consumed by this stream"
            )

        with self._transaction():
            self._connection.execute(
                """
                UPDATE events
                SET status = 'pending'
                WHERE sequence_number IN (
                    SELECT sequence_number
                    FROM batch_events
                    WHERE batch_id = ?
                )
                """,
                (batch_id,),
            )

            self._record_lifecycle_in_transaction(
                event_type="BATCH_PROCESSING_FAILED",
                batch_id=batch_id,
                event_count=len(batch),
                error_type=error_type,
            )

        self._active_batches.pop(id(batch), None)

    def acknowledge_analysis(self, batch: list[Any], result: dict[str, Any]) -> None:
        """Acknowledge a batch together with its configured analysis audit summary."""
        audit_event = (
            self._analysis_audit_factory(result)
            if self._audit_trail is not None and self._analysis_audit_factory is not None
            else None
        )
        self.acknowledge_batch(batch, audit_event=audit_event)

    def acknowledge_batch(
        self, batch: list[Any], *, audit_event: dict[str, Any] | None = None
    ) -> None:
        """Mark a successfully processed batch as completed."""
        if audit_event is not None and self._audit_trail is None:
            raise ValueError("audit_event requires a configured PersistentAuditTrail")
        if not batch:
            return

        batch_id = self._active_batches.get(id(batch))
        if batch_id is None:
            raise ValueError(
                "Cannot acknowledge a batch not consumed by this stream"
            )

        with self._transaction():
            self._connection.execute(
                """
                UPDATE events
                SET status = 'completed'
                WHERE sequence_number IN (
                    SELECT sequence_number
                    FROM batch_events
                    WHERE batch_id = ?
                )
                """,
                (batch_id,),
            )

            self._connection.execute(
                """
                UPDATE batches
                SET status = 'acknowledged'
                WHERE batch_id = ?
                """,
                (batch_id,),
            )

            self._record_lifecycle_in_transaction(
                event_type="BATCH_PROCESSING_SUCCEEDED",
                batch_id=batch_id,
                event_count=len(batch),
            )
            if audit_event is not None:
                self._audit_trail.record_in_transaction(
                    self._connection, {**audit_event, "batch_id": batch_id}
                )

        # Keep batch_events and the acknowledged batch for audit history.
        self._active_batches.pop(id(batch), None)

    def close(self) -> None:
        """Close the SQLite connection only when this stream owns it."""
        with self._connection_lock:
            if self._owns_connection:
                self._connection.close()

    def __enter__(self) -> PersistentEventStream:
        return self

    def __exit__(
        self,
        exc_type: Any,
        exc_value: Any,
        traceback: Any,
    ) -> None:
        self.close()
