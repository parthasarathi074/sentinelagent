from __future__ import annotations

from threading import Event, Thread

from sentinelagent.persistent_audit import PersistentAuditTrail
from sentinelagent.persistent_event_stream import PersistentEventStream


def test_dashboard_queue_reads_wait_for_shared_audit_connection_lock(tmp_path):
    audit = PersistentAuditTrail(tmp_path / "audit.sqlite3")
    stream = PersistentEventStream(
        audit.database_path,
        audit_trail=audit,
    )
    lock_acquired = Event()
    release_lock = Event()
    read_completed = Event()
    result: dict[str, object] = {}

    def hold_connection_lock() -> None:
        with audit._lock:
            lock_acquired.set()
            release_lock.wait(timeout=3)

    def read_dashboard_queue() -> None:
        result["size"] = stream.size()
        result["oldest"] = stream.oldest_event_time()
        read_completed.set()

    lock_thread = Thread(target=hold_connection_lock)
    reader_thread = Thread(target=read_dashboard_queue)

    try:
        lock_thread.start()
        assert lock_acquired.wait(timeout=2)

        reader_thread.start()
        # The dashboard must wait while another operation owns the shared
        # SQLite connection lock; it must not read during an audit transaction.
        assert not read_completed.wait(timeout=0.1)

    finally:
        release_lock.set()
        lock_thread.join(timeout=2)
        if reader_thread.ident is not None:
            reader_thread.join(timeout=2)
        stream.close()
        audit.close()

    assert not lock_thread.is_alive()
    assert not reader_thread.is_alive()
    assert read_completed.is_set()
    assert result == {"size": 0, "oldest": None}
