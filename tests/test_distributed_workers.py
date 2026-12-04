from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from sentinelagent.distributed_workers import (
    LeaseLostError,
    SentinelWorker,
    SharedCoordinationStore,
    WorkerStatus,
)
from sentinelagent.event_stream import EventStream
from sentinelagent.micro_batch import MicroBatchProcessor


ROOT = Path(__file__).resolve().parents[1]


def _event(
    event_id: str,
    edge_id: str = "edge-A-B",
    src: str = "runtime-A-001",
    dst: str = "runtime-B-001",
    ts: str = "2026-12-04T10:00:00+00:00",
    seq: int = 0,
) -> dict:
    return {
        "event_id": event_id,
        "edge_id": edge_id,
        "source_runtime_id": src,
        "target_runtime_id": dst,
        "timestamp": ts,
        "seq": seq,
    }


def test_single_worker_lifecycle_and_heartbeat(tmp_path: Path):
    now = {"t": 100.0}
    store = SharedCoordinationStore(tmp_path / "coord.sqlite3", clock=lambda: now["t"])
    try:
        store.enqueue_event(_event("e-1"))
        store.enqueue_event(_event("e-2"))
        worker = SentinelWorker("worker-1", store, batch_size=5)
        reg = worker.start({"zone": "local"})
        assert reg.status == WorkerStatus.ACTIVE

        now["t"] += 2.0
        hb = worker.heartbeat()
        assert hb.last_heartbeat == 102.0

        batches = worker.run_until_idle()
        assert batches == 1
        assert store.queue_counts() == {"pending": 0, "leased": 0, "completed": 2}
        snap = store.load_cross_batch_snapshot()
        assert snap["runtime_target_interactions"] == {"runtime-A-001": {"runtime-B-001": 2}}

        worker.stop()
        assert store.get_worker("worker-1").status == WorkerStatus.STOPPED
    finally:
        store.close()


def test_multiple_independent_worker_processes_process_without_duplication(tmp_path: Path):
    db_path = tmp_path / "multiprocess-coord.sqlite3"
    store = SharedCoordinationStore(db_path)
    try:
        # 4 distinct edges x 5 events each = 20 events
        for edge_idx in range(4):
            edge_id = f"edge-{edge_idx}"
            for i in range(5):
                store.enqueue_event(
                    _event(
                        f"mp-{edge_idx}-{i}",
                        edge_id=edge_id,
                        src=f"runtime-S{edge_idx}",
                        dst=f"runtime-T{edge_idx}",
                        seq=i,
                    )
                )
    finally:
        store.close()

    worker_script = str(ROOT / "scripts" / "run_worker.py")
    procs = [
        subprocess.Popen(
            [
                sys.executable,
                worker_script,
                "--worker-id",
                f"proc-worker-{idx}",
                "--coordination-db",
                str(db_path),
                "--batch-size",
                "3",
                "--once",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for idx in range(3)
    ]
    for proc in procs:
        stdout, stderr = proc.communicate(timeout=15)
        assert proc.returncode == 0, stderr

    verify_store = SharedCoordinationStore(db_path)
    try:
        assert verify_store.queue_counts() == {"pending": 0, "leased": 0, "completed": 20}
        snap = verify_store.load_cross_batch_snapshot()
        total_interactions = sum(
            cnt
            for targets in snap["runtime_target_interactions"].values()
            for cnt in targets.values()
        )
        assert total_interactions == 20
        workers = {w.worker_id: w for w in verify_store.list_workers()}
        assert set(workers) == {"proc-worker-0", "proc-worker-1", "proc-worker-2"}
        assert sum(w.processed_events for w in workers.values()) == 20
        assert all(w.status == WorkerStatus.STOPPED for w in workers.values())
    finally:
        verify_store.close()


def test_worker_crash_lease_expiry_and_recovery(tmp_path: Path):
    now = {"t": 1000.0}
    store = SharedCoordinationStore(tmp_path / "crash.sqlite3", clock=lambda: now["t"])
    try:
        store.enqueue_event(_event("crash-e1"))
        store.enqueue_event(_event("crash-e2"))

        crashed = SentinelWorker("worker-crashed", store, batch_size=5, lease_seconds=5.0)
        crashed.start()
        claimed = store.claim_batch("worker-crashed", max_events=5, lease_seconds=5.0)
        assert claimed is not None
        assert store.queue_counts()["leased"] == 2

        # Advance time past lease TTL and heartbeat TTL (simulate worker crash)
        now["t"] += 10.0
        stale = store.mark_stale_workers_unhealthy(heartbeat_ttl_seconds=6.0)
        assert stale == ["worker-crashed"]
        assert store.get_worker("worker-crashed").status == WorkerStatus.UNHEALTHY

        # Expired lease cannot be acknowledged by the crashed worker
        with pytest.raises(LeaseLostError):
            store.acknowledge_batch("worker-crashed", claimed.lease_token, claimed.batch_id)

        healthy = SentinelWorker("worker-healthy", store, batch_size=5, lease_seconds=5.0)
        healthy.start()
        assert healthy.run_until_idle() == 1
        assert store.queue_counts() == {"pending": 0, "leased": 0, "completed": 2}
    finally:
        store.close()


def test_worker_restart_and_coordinator_lease_exclusivity(tmp_path: Path):
    now = {"t": 500.0}
    store = SharedCoordinationStore(tmp_path / "restart.sqlite3", clock=lambda: now["t"])
    try:
        tok1 = store.acquire_coordinator_lease("coord-1", ttl_seconds=10.0)
        assert tok1 is not None
        # Second coordinator cannot steal an active lease
        assert store.acquire_coordinator_lease("coord-2", ttl_seconds=10.0) is None

        store.enqueue_event(_event("r-1"))
        w1 = SentinelWorker("worker-restartable", store, batch_size=1)
        w1.start()
        assert w1.run_until_idle() == 1
        w1.stop()

        store.enqueue_event(_event("r-2"))
        w2 = SentinelWorker("worker-restartable", store, batch_size=1)
        w2.start()
        assert w2.run_until_idle() == 1
        assert store.get_worker("worker-restartable").processed_events == 2

        now["t"] += 15.0
        tok2 = store.acquire_coordinator_lease("coord-2", ttl_seconds=10.0)
        assert tok2 is not None
        assert store.release_coordinator_lease("coord-2") is True
    finally:
        store.close()


def test_duplicate_event_and_ordering_preserved(tmp_path: Path):
    store = SharedCoordinationStore(tmp_path / "order.sqlite3")
    try:
        assert store.enqueue_event(_event("dup-1", edge_id="edge-1", seq=1)) is True
        assert store.enqueue_event(_event("dup-1", edge_id="edge-1", seq=1)) is False
        with pytest.raises(ValueError, match="conflicting content"):
            store.enqueue_event(_event("dup-1", edge_id="edge-1", seq=99))

        store.enqueue_event(_event("ord-2", edge_id="edge-1", seq=2))
        store.enqueue_event(_event("ord-3", edge_id="edge-1", seq=3))

        seen_seqs: list[int] = []
        worker = SentinelWorker(
            "worker-order",
            store,
            batch_size=2,
            batch_callback=lambda claimed, _res: seen_seqs.extend(
                ev["seq"] for ev in claimed.events
            ),
        )
        worker.start()
        worker.run_until_idle()
        assert seen_seqs == [1, 2, 3]
    finally:
        store.close()


def test_concurrent_worker_processing_no_lost_or_duplicate_events(tmp_path: Path):
    store = SharedCoordinationStore(tmp_path / "concurrent.sqlite3")
    try:
        for edge_idx in range(6):
            for i in range(4):
                store.enqueue_event(
                    _event(
                        f"conc-{edge_idx}-{i}",
                        edge_id=f"edge-{edge_idx}",
                        src=f"src-{edge_idx}",
                        dst="shared-dst",
                    )
                )
        worker = SentinelWorker("worker-pool", store, batch_size=2, concurrency=4)
        worker.start()
        processed_batches = worker.run_until_idle()
        assert processed_batches == 12
        assert store.queue_counts() == {"pending": 0, "leased": 0, "completed": 24}
    finally:
        store.close()


def test_micro_batch_timeout_late_events_duplicates_and_incomplete_flush():
    now = {"t": 0.0}
    stream = EventStream(clock=lambda: now["t"])
    handled: list[list[dict]] = []

    processor = MicroBatchProcessor(
        stream,
        batch_size=5,
        batch_handler=handled.append,
        max_wait_seconds=2.0,
        clock=lambda: now["t"],
        group_by_edge=True,
        allowed_lateness_seconds=5.0,
        deduplicate_events=True,
    )

    stream.publish(_event("mb-1", edge_id="edge-B", ts="2026-12-04T10:00:10+00:00"))
    stream.publish(_event("mb-2", edge_id="edge-A", ts="2026-12-04T10:00:20+00:00"))
    stream.publish(_event("mb-2", edge_id="edge-A", ts="2026-12-04T10:00:20+00:00"))  # duplicate

    # Before timeout and before batch_size=5, nothing processes
    assert processor.process_once() == []

    # Advance clock past max_wait_seconds -> partial batch fires
    now["t"] = 2.5
    batch = processor.process_once()
    assert len(batch) == 3
    assert len(handled) == 1
    # Deduplicated + edge-grouped order
    assert [ev["event_id"] for ev in handled[0]] == ["mb-2", "mb-1"]

    # Late event (> 5s behind watermark 10:00:20) and incomplete flush
    stream.publish(_event("mb-late", edge_id="edge-A", ts="2026-12-04T10:00:00+00:00"))
    flushed = processor.flush_incomplete()
    assert len(flushed) == 1

    metrics = processor.metrics_snapshot()
    assert metrics["batches_completed"] == 2
    assert metrics["incomplete_batches_flushed"] == 2
    assert metrics["duplicates_filtered"] == 1
    assert metrics["late_events_flagged"] == 1
    assert metrics["last_features"]["late_event_ids"] == ["mb-late"]
