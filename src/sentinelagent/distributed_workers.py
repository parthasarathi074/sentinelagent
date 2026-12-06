"""Distributed SentinelAgent worker lifecycle, lease coordination, and shared state."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import socket
import sqlite3
import time
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from threading import Event, RLock
from typing import Any

from sentinelagent.analysis import AnalysisEngine
from sentinelagent.batch_worker import BatchWorker
from sentinelagent.collusion import CollusionAssessor
from sentinelagent.event_stream import EventStream
from sentinelagent.falkordb_graph import FalkorDBInteractionGraph
from sentinelagent.interaction_graph import InteractionGraph
from sentinelagent.micro_batch import MicroBatchProcessor, _parse_event_timestamp


logger = logging.getLogger(__name__)


class WorkerStatus(str, Enum):
    STARTING = "STARTING"
    ACTIVE = "ACTIVE"
    UNHEALTHY = "UNHEALTHY"
    STOPPED = "STOPPED"


class LeaseLostError(RuntimeError):
    """Raised when a worker attempts to commit a batch whose lease expired or moved."""


class CoordinationError(RuntimeError):
    """Raised when distributed coordination state cannot be updated safely."""


@dataclass(frozen=True)
class WorkerRecord:
    worker_id: str
    pid: int
    hostname: str
    status: WorkerStatus
    registered_at: float
    last_heartbeat: float
    processed_batches: int
    processed_events: int
    failed_batches: int
    metadata: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "worker_id": self.worker_id,
            "pid": self.pid,
            "hostname": self.hostname,
            "status": self.status.value,
            "registered_at": self.registered_at,
            "last_heartbeat": self.last_heartbeat,
            "processed_batches": self.processed_batches,
            "processed_events": self.processed_events,
            "failed_batches": self.failed_batches,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class ClaimedBatch:
    batch_id: str
    lease_token: str
    edge_id: str
    events: list[dict[str, Any]]
    sequence_numbers: tuple[int, ...]


class SharedCoordinationStore:
    """SQLite WAL-backed shared coordination state for multi-process workers.

    Coordinates worker registration, heartbeats, active-coordinator leader
    leases, per-``edge_id`` ordered batch leases, idempotent deduplication, and
    persistent cross-batch interaction aggregates across independent processes.
    """

    def __init__(
        self,
        database_path: str | Path,
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.database_path = str(database_path)
        self._clock = clock
        self._lock = RLock()
        if self.database_path != ":memory:":
            Path(self.database_path).parent.mkdir(parents=True, exist_ok=True)
        self._connection = sqlite3.connect(
            self.database_path,
            timeout=10.0,
            isolation_level=None,
            check_same_thread=False,
        )
        self._connection.row_factory = sqlite3.Row
        with self._lock:
            self._connection.execute("PRAGMA busy_timeout = 10000")
            self._connection.execute("PRAGMA journal_mode = WAL")
            self._connection.execute("PRAGMA synchronous = FULL")
            self._create_tables()

    @contextmanager
    def _transaction(self):
        with self._lock:
            deadline = time.monotonic() + 10.0
            while True:
                try:
                    self._connection.execute("BEGIN IMMEDIATE")
                    break
                except sqlite3.OperationalError as exc:
                    if "locked" in str(exc).lower() and time.monotonic() < deadline:
                        time.sleep(0.01)
                        continue
                    raise CoordinationError(f"Coordination database unavailable: {exc}") from exc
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

    def _create_tables(self) -> None:
        with self._transaction():
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS workers (
                    worker_id TEXT PRIMARY KEY,
                    pid INTEGER NOT NULL,
                    hostname TEXT NOT NULL,
                    status TEXT NOT NULL,
                    registered_at REAL NOT NULL,
                    last_heartbeat REAL NOT NULL,
                    processed_batches INTEGER NOT NULL DEFAULT 0,
                    processed_events INTEGER NOT NULL DEFAULT 0,
                    failed_batches INTEGER NOT NULL DEFAULT 0,
                    metadata_json TEXT NOT NULL
                )
                """
            )
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS coordinator_leases (
                    lease_name TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    lease_token TEXT NOT NULL,
                    expires_at REAL NOT NULL
                )
                """
            )
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS distributed_events (
                    sequence_number INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT UNIQUE,
                    edge_id TEXT NOT NULL,
                    event_json TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (status IN ('pending', 'leased', 'completed')),
                    batch_id TEXT,
                    owner_worker_id TEXT,
                    lease_token TEXT,
                    lease_expires_at REAL,
                    created_at REAL NOT NULL,
                    completed_at REAL
                )
                """
            )
            self._connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_dist_events_status_seq
                ON distributed_events(status, edge_id, sequence_number)
                """
            )
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS distributed_processed_batches (
                    batch_id TEXT PRIMARY KEY,
                    worker_id TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    processed_at REAL NOT NULL
                )
                """
            )
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS distributed_cross_batch_interactions (
                    source_runtime_id TEXT NOT NULL,
                    target_runtime_id TEXT NOT NULL,
                    interaction_count INTEGER NOT NULL,
                    PRIMARY KEY (source_runtime_id, target_runtime_id)
                )
                """
            )
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS distributed_batch_results (
                    batch_id TEXT PRIMARY KEY,
                    worker_id TEXT NOT NULL,
                    edge_id TEXT NOT NULL,
                    analysis_json TEXT NOT NULL,
                    coordinator_applied INTEGER NOT NULL DEFAULT 0,
                    processed_at REAL NOT NULL,
                    coordinator_result_json TEXT
                )
                """
            )
            cols = {
                str(row["name"])
                for row in self._connection.execute(
                    "PRAGMA table_info(distributed_batch_results)"
                ).fetchall()
            }
            if "coordinator_result_json" not in cols:
                self._connection.execute(
                    "ALTER TABLE distributed_batch_results ADD COLUMN coordinator_result_json TEXT"
                )

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def __enter__(self) -> SharedCoordinationStore:
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Worker registration & health
    # ------------------------------------------------------------------

    def register_worker(
        self,
        worker_id: str,
        *,
        pid: int | None = None,
        hostname: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> WorkerRecord:
        if not isinstance(worker_id, str) or not worker_id.strip():
            raise ValueError("worker_id must be a non-empty string")
        now = float(self._clock())
        resolved_pid = os.getpid() if pid is None else pid
        resolved_host = socket.gethostname() if hostname is None else hostname
        meta_json = json.dumps(metadata or {}, sort_keys=True)
        with self._transaction():
            self._connection.execute(
                """
                INSERT INTO workers (
                    worker_id, pid, hostname, status, registered_at, last_heartbeat,
                    processed_batches, processed_events, failed_batches, metadata_json
                )
                VALUES (?, ?, ?, ?, ?, ?, 0, 0, 0, ?)
                ON CONFLICT(worker_id) DO UPDATE SET
                    pid = excluded.pid,
                    hostname = excluded.hostname,
                    status = excluded.status,
                    last_heartbeat = excluded.last_heartbeat,
                    metadata_json = excluded.metadata_json
                """,
                (
                    worker_id,
                    resolved_pid,
                    resolved_host,
                    WorkerStatus.ACTIVE.value,
                    now,
                    now,
                    meta_json,
                ),
            )
        record = self.get_worker(worker_id)
        assert record is not None
        return record

    def heartbeat(
        self,
        worker_id: str,
        *,
        status: WorkerStatus = WorkerStatus.ACTIVE,
    ) -> WorkerRecord:
        now = float(self._clock())
        with self._transaction():
            cursor = self._connection.execute(
                """
                UPDATE workers
                SET last_heartbeat = ?, status = ?
                WHERE worker_id = ?
                """,
                (now, status.value, worker_id),
            )
            if cursor.rowcount != 1:
                raise KeyError(f"Unknown worker: {worker_id}")
        record = self.get_worker(worker_id)
        assert record is not None
        return record

    def mark_worker_stopped(self, worker_id: str) -> None:
        now = float(self._clock())
        with self._transaction():
            self._connection.execute(
                "UPDATE workers SET status = ?, last_heartbeat = ? WHERE worker_id = ?",
                (WorkerStatus.STOPPED.value, now, worker_id),
            )

    def mark_stale_workers_unhealthy(self, heartbeat_ttl_seconds: float) -> list[str]:
        if heartbeat_ttl_seconds <= 0:
            raise ValueError("heartbeat_ttl_seconds must be positive")
        cutoff = float(self._clock()) - heartbeat_ttl_seconds
        with self._transaction():
            rows = self._connection.execute(
                """
                SELECT worker_id FROM workers
                WHERE status = ? AND last_heartbeat < ?
                """,
                (WorkerStatus.ACTIVE.value, cutoff),
            ).fetchall()
            stale = [str(row["worker_id"]) for row in rows]
            if stale:
                placeholders = ", ".join("?" for _ in stale)
                self._connection.execute(
                    f"UPDATE workers SET status = ? WHERE worker_id IN ({placeholders})",
                    [WorkerStatus.UNHEALTHY.value, *stale],
                )
            return stale

    def get_worker(self, worker_id: str) -> WorkerRecord | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT * FROM workers WHERE worker_id = ?", (worker_id,)
            ).fetchone()
            return self._row_to_worker(row) if row is not None else None

    def list_workers(self) -> list[WorkerRecord]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT * FROM workers ORDER BY worker_id"
            ).fetchall()
            return [self._row_to_worker(row) for row in rows]

    @staticmethod
    def _row_to_worker(row: sqlite3.Row) -> WorkerRecord:
        return WorkerRecord(
            worker_id=str(row["worker_id"]),
            pid=int(row["pid"]),
            hostname=str(row["hostname"]),
            status=WorkerStatus(str(row["status"])),
            registered_at=float(row["registered_at"]),
            last_heartbeat=float(row["last_heartbeat"]),
            processed_batches=int(row["processed_batches"]),
            processed_events=int(row["processed_events"]),
            failed_batches=int(row["failed_batches"]),
            metadata=json.loads(str(row["metadata_json"])),
        )

    # ------------------------------------------------------------------
    # Coordinator leader lease
    # ------------------------------------------------------------------

    def acquire_coordinator_lease(
        self,
        owner_id: str,
        *,
        lease_name: str = "active-coordinator",
        ttl_seconds: float = 15.0,
    ) -> str | None:
        """Acquire or renew an exclusive coordinator lease; return token or None."""
        if not owner_id.strip():
            raise ValueError("owner_id must be a non-empty string")
        now = float(self._clock())
        expires_at = now + ttl_seconds
        token = uuid.uuid4().hex
        with self._transaction():
            row = self._connection.execute(
                "SELECT owner_id, lease_token, expires_at FROM coordinator_leases WHERE lease_name = ?",
                (lease_name,),
            ).fetchone()
            if row is None or float(row["expires_at"]) <= now or row["owner_id"] == owner_id:
                chosen_token = (
                    str(row["lease_token"])
                    if row is not None and row["owner_id"] == owner_id and float(row["expires_at"]) > now
                    else token
                )
                self._connection.execute(
                    """
                    INSERT INTO coordinator_leases (lease_name, owner_id, lease_token, expires_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(lease_name) DO UPDATE SET
                        owner_id = excluded.owner_id,
                        lease_token = excluded.lease_token,
                        expires_at = excluded.expires_at
                    """,
                    (lease_name, owner_id, chosen_token, expires_at),
                )
                return chosen_token
            return None

    def release_coordinator_lease(
        self,
        owner_id: str,
        *,
        lease_name: str = "active-coordinator",
    ) -> bool:
        with self._transaction():
            cursor = self._connection.execute(
                "DELETE FROM coordinator_leases WHERE lease_name = ? AND owner_id = ?",
                (lease_name, owner_id),
            )
            return cursor.rowcount == 1

    # ------------------------------------------------------------------
    # Event publication, leasing, recovery & idempotent ack
    # ------------------------------------------------------------------

    def enqueue_event(self, event: dict[str, Any]) -> bool:
        """Enqueue an event idempotently by ``event_id``. Return True if newly inserted."""
        if not isinstance(event, dict):
            raise TypeError("event must be a dictionary")
        event_id = event.get("event_id")
        if event_id is not None and (not isinstance(event_id, str) or not event_id.strip()):
            raise ValueError("event_id must be a non-empty string when present")
        edge_id = event.get("edge_id") or "default-edge"
        if not isinstance(edge_id, str) or not edge_id.strip():
            raise ValueError("edge_id must be a non-empty string")
        payload = json.dumps(event, sort_keys=True, ensure_ascii=False, allow_nan=False)
        now = float(self._clock())
        with self._transaction():
            if event_id is not None:
                existing = self._connection.execute(
                    "SELECT event_json FROM distributed_events WHERE event_id = ?",
                    (event_id,),
                ).fetchone()
                if existing is not None:
                    if existing["event_json"] != payload:
                        raise ValueError(f"Duplicate event_id '{event_id}' with conflicting content")
                    return False
            self._connection.execute(
                """
                INSERT INTO distributed_events (
                    event_id, edge_id, event_json, status, created_at
                )
                VALUES (?, ?, ?, 'pending', ?)
                """,
                (event_id, edge_id, payload, now),
            )
            return True

    def reclaim_expired_leases(self) -> int:
        """Return expired leased events back to pending so healthy workers recover them."""
        now = float(self._clock())
        with self._transaction():
            cursor = self._connection.execute(
                """
                UPDATE distributed_events
                SET status = 'pending',
                    batch_id = NULL,
                    owner_worker_id = NULL,
                    lease_token = NULL,
                    lease_expires_at = NULL
                WHERE status = 'leased' AND lease_expires_at <= ?
                """,
                (now,),
            )
            return int(cursor.rowcount)

    def claim_batch(
        self,
        worker_id: str,
        *,
        max_events: int = 10,
        lease_seconds: float = 30.0,
    ) -> ClaimedBatch | None:
        """Atomically claim up to ``max_events`` pending events for one unleased ``edge_id``."""
        if max_events < 1:
            raise ValueError("max_events must be >= 1")
        if lease_seconds <= 0:
            raise ValueError("lease_seconds must be > 0")
        now = float(self._clock())
        expires_at = now + lease_seconds
        batch_id = str(uuid.uuid4())
        lease_token = uuid.uuid4().hex

        with self._transaction():
            # Reclaim expired leases before assigning new work.
            self._connection.execute(
                """
                UPDATE distributed_events
                SET status = 'pending',
                    batch_id = NULL,
                    owner_worker_id = NULL,
                    lease_token = NULL,
                    lease_expires_at = NULL
                WHERE status = 'leased' AND lease_expires_at <= ?
                """,
                (now,),
            )

            # Pick oldest pending edge_id that is not currently leased by any worker.
            edge_row = self._connection.execute(
                """
                SELECT pending.edge_id
                FROM distributed_events AS pending
                WHERE pending.status = 'pending'
                  AND pending.edge_id NOT IN (
                      SELECT DISTINCT leased.edge_id
                      FROM distributed_events AS leased
                      WHERE leased.status = 'leased' AND leased.lease_expires_at > ?
                  )
                ORDER BY pending.sequence_number ASC
                LIMIT 1
                """,
                (now,),
            ).fetchone()
            if edge_row is None:
                return None

            chosen_edge_id = str(edge_row["edge_id"])
            rows = self._connection.execute(
                """
                SELECT sequence_number, event_json
                FROM distributed_events
                WHERE status = 'pending' AND edge_id = ?
                ORDER BY sequence_number ASC
                LIMIT ?
                """,
                (chosen_edge_id, max_events),
            ).fetchall()
            if not rows:
                return None

            seq_nums = tuple(int(r["sequence_number"]) for r in rows)
            placeholders = ", ".join("?" for _ in seq_nums)
            self._connection.execute(
                f"""
                UPDATE distributed_events
                SET status = 'leased',
                    batch_id = ?,
                    owner_worker_id = ?,
                    lease_token = ?,
                    lease_expires_at = ?
                WHERE sequence_number IN ({placeholders})
                """,
                [batch_id, worker_id, lease_token, expires_at, *seq_nums],
            )
            events = [json.loads(str(r["event_json"])) for r in rows]
            return ClaimedBatch(
                batch_id=batch_id,
                lease_token=lease_token,
                edge_id=chosen_edge_id,
                events=events,
                sequence_numbers=seq_nums,
            )

    def release_batch(self, worker_id: str, lease_token: str, batch_id: str) -> int:
        """Release a failed batch back to pending and increment worker failure count."""
        with self._transaction():
            cursor = self._connection.execute(
                """
                UPDATE distributed_events
                SET status = 'pending',
                    batch_id = NULL,
                    owner_worker_id = NULL,
                    lease_token = NULL,
                    lease_expires_at = NULL
                WHERE batch_id = ? AND owner_worker_id = ? AND lease_token = ? AND status = 'leased'
                """,
                (batch_id, worker_id, lease_token),
            )
            if cursor.rowcount > 0:
                self._connection.execute(
                    "UPDATE workers SET failed_batches = failed_batches + 1 WHERE worker_id = ?",
                    (worker_id,),
                )
            return int(cursor.rowcount)

    def acknowledge_batch(
        self,
        worker_id: str,
        lease_token: str,
        batch_id: str,
        analysis_result: dict[str, Any] | None = None,
        *,
        edge_id: str = "default-edge",
    ) -> int:
        """Verify lease ownership and atomically complete events + merge cross-batch state."""
        now = float(self._clock())
        with self._transaction():
            rows = self._connection.execute(
                """
                SELECT sequence_number, owner_worker_id, lease_token, lease_expires_at, status
                FROM distributed_events
                WHERE batch_id = ?
                """,
                (batch_id,),
            ).fetchall()
            if not rows or any(
                row["status"] != "leased"
                or row["owner_worker_id"] != worker_id
                or row["lease_token"] != lease_token
                or float(row["lease_expires_at"]) <= now
                for row in rows
            ):
                raise LeaseLostError(
                    f"Worker '{worker_id}' no longer holds a valid lease for batch '{batch_id}'"
                )

            cursor = self._connection.execute(
                """
                UPDATE distributed_events
                SET status = 'completed',
                    completed_at = ?,
                    lease_token = NULL,
                    lease_expires_at = NULL
                WHERE batch_id = ? AND owner_worker_id = ? AND lease_token = ? AND status = 'leased'
                """,
                (now, batch_id, worker_id, lease_token),
            )
            completed_count = int(cursor.rowcount)
            self._connection.execute(
                """
                UPDATE workers
                SET processed_batches = processed_batches + 1,
                    processed_events = processed_events + ?,
                    last_heartbeat = ?
                WHERE worker_id = ?
                """,
                (completed_count, now, worker_id),
            )

            if analysis_result is not None:
                analysis_json = json.dumps(
                    analysis_result,
                    sort_keys=True,
                    default=lambda obj: (
                        obj.to_dict()
                        if hasattr(obj, "to_dict") and callable(obj.to_dict)
                        else (obj.value if hasattr(obj, "value") else str(obj))
                    ),
                )
                fingerprint = hashlib.sha256(analysis_json.encode("utf-8")).hexdigest()
                already = self._connection.execute(
                    "SELECT fingerprint FROM distributed_processed_batches WHERE batch_id = ?",
                    (batch_id,),
                ).fetchone()
                if already is None:
                    self._connection.execute(
                        "INSERT INTO distributed_processed_batches VALUES (?, ?, ?, ?)",
                        (batch_id, worker_id, fingerprint, now),
                    )
                    self._connection.execute(
                        """
                        INSERT INTO distributed_batch_results
                            (batch_id, worker_id, edge_id, analysis_json, coordinator_applied, processed_at)
                        VALUES (?, ?, ?, ?, 0, ?)
                        """,
                        (batch_id, worker_id, edge_id, analysis_json, now),
                    )
                    interactions = analysis_result.get("runtime_target_interactions", {})
                    if isinstance(interactions, dict):
                        for src, targets in interactions.items():
                            if not isinstance(targets, dict):
                                continue
                            for dst, cnt in targets.items():
                                if isinstance(cnt, int) and cnt > 0:
                                    self._connection.execute(
                                        """
                                        INSERT INTO distributed_cross_batch_interactions
                                            (source_runtime_id, target_runtime_id, interaction_count)
                                        VALUES (?, ?, ?)
                                        ON CONFLICT(source_runtime_id, target_runtime_id)
                                        DO UPDATE SET
                                            interaction_count = interaction_count + excluded.interaction_count
                                        """,
                                        (src, dst, cnt),
                                    )
            return completed_count

    def list_pending_coordinator_results(self, *, limit: int = 20) -> list[dict[str, Any]]:
        """Return worker-completed batch analyses not yet applied by the coordinator."""
        if limit < 1:
            raise ValueError("limit must be >= 1")
        with self._lock:
            rows = self._connection.execute(
                """
                SELECT batch_id, worker_id, edge_id, analysis_json, processed_at
                FROM distributed_batch_results
                WHERE coordinator_applied = 0
                ORDER BY processed_at ASC, batch_id ASC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            results.append(
                {
                    "batch_id": str(row["batch_id"]),
                    "worker_id": str(row["worker_id"]),
                    "edge_id": str(row["edge_id"]),
                    "analysis_result": json.loads(str(row["analysis_json"])),
                    "processed_at": float(row["processed_at"]),
                }
            )
        return results

    def mark_batch_coordinator_applied(
        self,
        batch_id: str,
        *,
        coordinator_result: dict[str, Any] | None = None,
    ) -> bool:
        """Mark a worker batch analysis as applied by the coordinator and persist its outcome."""
        coord_json = (
            json.dumps(
                coordinator_result,
                sort_keys=True,
                default=lambda obj: (
                    obj.to_dict()
                    if hasattr(obj, "to_dict") and callable(obj.to_dict)
                    else (obj.value if hasattr(obj, "value") else str(obj))
                ),
            )
            if coordinator_result is not None
            else None
        )
        with self._transaction():
            if coord_json is not None:
                cursor = self._connection.execute(
                    """
                    UPDATE distributed_batch_results
                    SET coordinator_applied = 1, coordinator_result_json = ?
                    WHERE batch_id = ?
                    """,
                    (coord_json, batch_id),
                )
            else:
                cursor = self._connection.execute(
                    "UPDATE distributed_batch_results SET coordinator_applied = 1 WHERE batch_id = ?",
                    (batch_id,),
                )
            return cursor.rowcount == 1

    def load_applied_coordinator_batches(self) -> list[dict[str, Any]]:
        """Return already-applied worker/coordinator batch results in processing order."""
        with self._lock:
            rows = self._connection.execute(
                """
                SELECT batch_id, worker_id, edge_id, analysis_json, coordinator_result_json, processed_at
                FROM distributed_batch_results
                WHERE coordinator_applied = 1
                ORDER BY processed_at ASC, batch_id ASC
                """
            ).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            raw_coord = row["coordinator_result_json"]
            results.append(
                {
                    "batch_id": str(row["batch_id"]),
                    "worker_id": str(row["worker_id"]),
                    "edge_id": str(row["edge_id"]),
                    "analysis_result": json.loads(str(row["analysis_json"])),
                    "coordinator_result": (
                        json.loads(str(raw_coord)) if raw_coord else None
                    ),
                    "processed_at": float(row["processed_at"]),
                }
            )
        return results

    def completed_event_ids(self) -> set[str]:
        """Return all completed event_ids stored in distributed_events."""
        with self._lock:
            rows = self._connection.execute(
                "SELECT event_id FROM distributed_events WHERE status = 'completed' AND event_id IS NOT NULL"
            ).fetchall()
            return {str(row["event_id"]) for row in rows}

    def queue_counts(self) -> dict[str, int]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT status, COUNT(*) AS cnt FROM distributed_events GROUP BY status"
            ).fetchall()
            counts = {"pending": 0, "leased": 0, "completed": 0}
            for row in rows:
                counts[str(row["status"])] = int(row["cnt"])
            return counts

    def load_cross_batch_snapshot(self) -> dict[str, Any]:
        """Return shared persistent cross-batch interaction counts and graph evidence."""
        with self._lock:
            rows = self._connection.execute(
                """
                SELECT source_runtime_id, target_runtime_id, interaction_count
                FROM distributed_cross_batch_interactions
                ORDER BY source_runtime_id, target_runtime_id
                """
            ).fetchall()
            batches_row = self._connection.execute(
                "SELECT COUNT(*) AS cnt FROM distributed_processed_batches"
            ).fetchone()

        counts: dict[str, dict[str, int]] = {}
        for row in rows:
            counts.setdefault(str(row["source_runtime_id"]), {})[
                str(row["target_runtime_id"])
            ] = int(row["interaction_count"])

        graph = InteractionGraph(counts)
        collusion = CollusionAssessor().assess(counts)
        return {
            "batches_processed": int(batches_row["cnt"]) if batches_row else 0,
            "runtime_target_interactions": counts,
            "interaction_graph": graph.snapshot(),
            "collusion_assessment": collusion,
        }


class SentinelWorker:
    """Independent worker that registers, heartbeats, leases batches, and runs analysis."""

    def __init__(
        self,
        worker_id: str,
        coordination_store: SharedCoordinationStore,
        *,
        batch_size: int = 10,
        lease_seconds: float = 30.0,
        concurrency: int = 1,
        analysis_engine: AnalysisEngine | None = None,
        falkordb_graph: FalkorDBInteractionGraph | None = None,
        batch_callback: Callable[[ClaimedBatch, dict[str, Any]], None] | None = None,
    ) -> None:
        if not isinstance(worker_id, str) or not worker_id.strip():
            raise ValueError("worker_id must be a non-empty string")
        if batch_size < 1:
            raise ValueError("batch_size must be >= 1")
        if lease_seconds <= 0:
            raise ValueError("lease_seconds must be > 0")
        if concurrency < 1:
            raise ValueError("concurrency must be >= 1")

        self.worker_id = worker_id
        self.store = coordination_store
        self.batch_size = batch_size
        self.lease_seconds = lease_seconds
        self.concurrency = concurrency
        self.analysis_engine = analysis_engine or AnalysisEngine(falkordb_graph=falkordb_graph)
        self.batch_callback = batch_callback
        self._stop_event = Event()
        self._micro_batch = MicroBatchProcessor(
            EventStream(),
            batch_size=batch_size,
            batch_handler=lambda _: None,
            group_by_edge=True,
            deduplicate_events=True,
        )
        self._batch_worker = BatchWorker(batch_handler=self._analyze_batch)

    def _analyze_batch(self, events: list[Any], batch_id: str | None = None) -> dict[str, Any]:
        started = time.perf_counter()
        deduped: list[Any] = []
        seen_ids: set[str] = set()
        for ev in events:
            if isinstance(ev, dict):
                ev_id = ev.get("event_id")
                if isinstance(ev_id, str) and ev_id.strip():
                    if ev_id in seen_ids:
                        continue
                    seen_ids.add(ev_id)
            deduped.append(ev)

        def _event_sort_key(item: Any) -> tuple[str, float]:
            if not isinstance(item, dict):
                return ("", 0.0)
            edge_key = str(item.get("edge_id") or "")
            parsed_ts = _parse_event_timestamp(item.get("timestamp"))
            return (edge_key, parsed_ts.timestamp() if parsed_ts is not None else 0.0)

        ordered = sorted(deduped, key=_event_sort_key)
        features = self._micro_batch.extract_features(ordered)
        result = self.analysis_engine.analyze(ordered)
        result["batch_features"] = features
        result["processing_duration_seconds"] = time.perf_counter() - started
        result["worker_id"] = self.worker_id
        return result

    def start(self, metadata: dict[str, Any] | None = None) -> WorkerRecord:
        return self.store.register_worker(
            self.worker_id,
            metadata={"concurrency": self.concurrency, **(metadata or {})},
        )

    def heartbeat(self) -> WorkerRecord:
        return self.store.heartbeat(self.worker_id, status=WorkerStatus.ACTIVE)

    def stop(self) -> None:
        self._stop_event.set()
        self.store.mark_worker_stopped(self.worker_id)

    def run_once(self) -> ClaimedBatch | None:
        """Claim one batch, analyze it, and acknowledge under lease ownership."""
        self.heartbeat()
        claimed = self.store.claim_batch(
            self.worker_id,
            max_events=self.batch_size,
            lease_seconds=self.lease_seconds,
        )
        if claimed is None:
            return None

        try:
            analysis_result = self._batch_worker.process(
                claimed.events,
                batch_id=claimed.batch_id,
            )
            if self.batch_callback is not None:
                self.batch_callback(claimed, analysis_result)
        except Exception:
            self.store.release_batch(
                self.worker_id, claimed.lease_token, claimed.batch_id
            )
            raise

        self.store.acknowledge_batch(
            self.worker_id,
            claimed.lease_token,
            claimed.batch_id,
            analysis_result=analysis_result,
            edge_id=claimed.edge_id,
        )
        return claimed

    def run_until_idle(self, *, max_batches: int = 1000) -> int:
        """Drain available batches using configured concurrency."""
        if self.concurrency == 1:
            processed = 0
            while processed < max_batches and not self._stop_event.is_set():
                if self.run_once() is None:
                    break
                processed += 1
            return processed

        processed = 0
        lock = RLock()

        def slot_loop() -> None:
            nonlocal processed
            while not self._stop_event.is_set():
                with lock:
                    if processed >= max_batches:
                        return
                claimed = self.run_once()
                if claimed is None:
                    return
                with lock:
                    processed += 1

        with ThreadPoolExecutor(max_workers=self.concurrency) as pool:
            futures = [pool.submit(slot_loop) for _ in range(self.concurrency)]
            for future in futures:
                future.result()
        return processed
