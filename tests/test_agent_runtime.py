from __future__ import annotations

import pytest

from sentinelagent.agent_runtime import (
    AgentExecutor,
    AgentHandlerNotRegisteredError,
    AgentNotActiveError,
)
from sentinelagent.models import AgentRecord
from sentinelagent.registry import AgentRegistry


def make_registry() -> AgentRegistry:
    registry = AgentRegistry()
    registry.register(
        AgentRecord(
            logical_agent_id="agent-A",
            runtime_agent_id="runtime-A-001",
            role="ingest",
            version="1.0",
            permissions={"message:send"},
            allowed_targets={"agent-B"},
        )
    )
    registry.register(
        AgentRecord(
            logical_agent_id="agent-B",
            runtime_agent_id="runtime-B-001",
            role="validator",
            version="1.0",
            permissions={"validation:execute"},
            allowed_targets={"agent-A"},
        )
    )
    registry.activate("runtime-A-001")
    registry.activate("runtime-B-001")
    return registry


def test_active_agent_executes_handler_and_returns_response():
    registry = make_registry()
    executor = AgentExecutor(registry)

    executor.register_handler(
        "runtime-B-001",
        lambda request: {
            "status": "processed",
            "received": request["message"],
        },
    )

    response = executor.execute(
        "runtime-B-001",
        {"message": "Validate this request"},
    )

    assert response == {
        "status": "processed",
        "received": "Validate this request",
    }
    registry.close()


def test_inactive_agent_cannot_execute_handler():
    registry = make_registry()
    executor = AgentExecutor(registry)

    executor.register_handler(
        "runtime-B-001",
        lambda request: {"status": "processed"},
    )
    registry.quarantine("runtime-B-001")

    with pytest.raises(AgentNotActiveError):
        executor.execute("runtime-B-001", {"message": "test"})

    registry.close()


def test_execution_requires_registered_handler():
    registry = make_registry()
    executor = AgentExecutor(registry)

    with pytest.raises(AgentHandlerNotRegisteredError):
        executor.execute("runtime-B-001", {"message": "test"})

    registry.close()


def test_handler_can_be_registered_only_once():
    registry = make_registry()
    executor = AgentExecutor(registry)

    executor.register_handler("runtime-B-001", lambda request: {"ok": True})

    with pytest.raises(ValueError, match="already registered"):
        executor.register_handler("runtime-B-001", lambda request: {"ok": False})

    registry.close()


def test_handler_registration_requires_existing_runtime():
    registry = make_registry()
    executor = AgentExecutor(registry)

    with pytest.raises(KeyError):
        executor.register_handler("unknown-runtime", lambda request: {"ok": True})

    registry.close()


def test_handler_cannot_modify_callers_original_request():
    registry = make_registry()
    executor = AgentExecutor(registry)

    original_request = {"items": ["original"]}

    def handler(request):
        request["items"].append("modified")
        return {"received": request["items"]}

    executor.register_handler("runtime-B-001", handler)
    response = executor.execute("runtime-B-001", original_request)

    assert original_request == {"items": ["original"]}
    assert response == {"received": ["original", "modified"]}
    registry.close()


def test_caller_cannot_modify_handlers_original_response():
    registry = make_registry()
    executor = AgentExecutor(registry)

    original_response = {"result": {"status": "approved"}}

    def handler(request):
        return original_response

    executor.register_handler("runtime-B-001", handler)
    response = executor.execute("runtime-B-001", {"message": "test"})

    response["result"]["status"] = "modified"

    assert original_response == {"result": {"status": "approved"}}
    registry.close()


def test_handler_exceptions_are_propagated():
    registry = make_registry()
    executor = AgentExecutor(registry)

    def failing_handler(request):
        raise RuntimeError("Agent processing failed")

    executor.register_handler("runtime-B-001", failing_handler)

    with pytest.raises(RuntimeError, match="Agent processing failed"):
        executor.execute("runtime-B-001", {"message": "test"})

    registry.close()


def test_handler_must_return_a_mapping():
    registry = make_registry()
    executor = AgentExecutor(registry)

    executor.register_handler("runtime-B-001", lambda request: "invalid response")

    with pytest.raises(TypeError, match="must return a mapping"):
        executor.execute("runtime-B-001", {"message": "test"})

    registry.close()


def test_unregister_handler():
    registry = make_registry()
    executor = AgentExecutor(registry)

    executor.register_handler("runtime-B-001", lambda request: {"ok": True})

    assert executor.unregister_handler("runtime-B-001") is True
    assert executor.unregister_handler("runtime-B-001") is False
    assert "runtime-B-001" not in executor.registered_runtime_ids

    registry.close()

def test_quarantine_blocks_new_work_and_waits_for_all_running_handlers():
    from threading import Event, Thread
    from time import monotonic, sleep

    from sentinelagent.agent_runtime import AgentNotActiveError
    from sentinelagent.models import AgentStatus

    registry = make_registry()
    executor = AgentExecutor(registry)

    started = {
        1: Event(),
        2: Event(),
    }
    release = {
        1: Event(),
        2: Event(),
    }

    responses = {}
    execution_errors = []
    quarantine_errors = []
    quarantine_finished = Event()

    def handler(request):
        slot = request["slot"]
        started[slot].set()

        if not release[slot].wait(timeout=5):
            raise TimeoutError("Test handler release timed out")

        return {"completed": slot}

    executor.register_handler("runtime-B-001", handler)

    def run_execution(slot):
        try:
            responses[slot] = executor.execute(
                "runtime-B-001",
                {"slot": slot},
            )
        except Exception as exc:
            execution_errors.append(exc)

    def run_quarantine():
        try:
            registry.quarantine("runtime-B-001")
        except Exception as exc:
            quarantine_errors.append(exc)
        finally:
            quarantine_finished.set()

    workers = [
        Thread(target=run_execution, args=(slot,), daemon=True)
        for slot in (1, 2)
    ]
    quarantine_thread = Thread(target=run_quarantine, daemon=True)

    try:
        for worker in workers:
            worker.start()

        assert started[1].wait(timeout=2)
        assert started[2].wait(timeout=2)

        quarantine_thread.start()

        deadline = monotonic() + 2
        while (
            registry.get("runtime-B-001").status != AgentStatus.QUARANTINED
            and monotonic() < deadline
        ):
            sleep(0.005)

        assert registry.get("runtime-B-001").status == AgentStatus.QUARANTINED

        # Quarantine must wait while both existing executions are running.
        assert not quarantine_finished.is_set()

        # New execution attempts must be rejected immediately.
        with pytest.raises(AgentNotActiveError):
            executor.execute("runtime-B-001", {"slot": 3})

        # Releasing only one handler must not complete quarantine.
        release[1].set()
        workers[0].join(timeout=2)

        assert not workers[0].is_alive()
        assert not quarantine_finished.is_set()

        # Quarantine completes only after the second handler finishes.
        release[2].set()

        assert quarantine_finished.wait(timeout=2)

    finally:
        release[1].set()
        release[2].set()

        for worker in workers:
            worker.join(timeout=3)

        if quarantine_thread.ident is not None:
            quarantine_thread.join(timeout=3)

        registry.close()

    assert all(not worker.is_alive() for worker in workers)
    assert not quarantine_thread.is_alive()
    assert execution_errors == []
    assert quarantine_errors == []
    assert responses == {
        1: {"completed": 1},
        2: {"completed": 2},
    }

def test_sqlite_registry_quarantine_waits_for_running_execution(tmp_path):
    from threading import Event, Thread
    from time import monotonic, sleep

    from sentinelagent.agent_runtime import AgentNotActiveError
    from sentinelagent.models import AgentStatus

    database_path = tmp_path / "registry.sqlite3"
    registry = AgentRegistry(database_path=database_path)

    registry.register(AgentRecord(
        logical_agent_id="agent-A",
        runtime_agent_id="runtime-A-001",
        role="ingest",
        version="1.0",
        permissions={"message:send"},
        allowed_targets={"agent-B"},
    ))
    registry.register(AgentRecord(
        logical_agent_id="agent-B",
        runtime_agent_id="runtime-B-001",
        role="validator",
        version="1.0",
        permissions={"validation:execute"},
        allowed_targets={"agent-A"},
    ))
    registry.activate("runtime-A-001")
    registry.activate("runtime-B-001")

    executor = AgentExecutor(registry)
    handler_started = Event()
    release_handler = Event()
    quarantine_finished = Event()
    execution_errors = []
    quarantine_errors = []

    def handler(request):
        handler_started.set()
        if not release_handler.wait(timeout=5):
            raise TimeoutError("Test handler release timed out")
        return {"status": "completed"}

    executor.register_handler("runtime-B-001", handler)

    def run_execution():
        try:
            executor.execute("runtime-B-001", {"message": "test"})
        except Exception as exc:
            execution_errors.append(exc)

    def run_quarantine():
        try:
            registry.quarantine("runtime-B-001")
        except Exception as exc:
            quarantine_errors.append(exc)
        finally:
            quarantine_finished.set()

    execution_thread = Thread(target=run_execution, daemon=True)
    quarantine_thread = Thread(target=run_quarantine, daemon=True)

    try:
        execution_thread.start()
        assert handler_started.wait(timeout=2)

        quarantine_thread.start()

        deadline = monotonic() + 2
        while (
            registry.get("runtime-B-001").status
            != AgentStatus.QUARANTINED
            and monotonic() < deadline
        ):
            sleep(0.005)

        assert registry.get("runtime-B-001").status == AgentStatus.QUARANTINED
        assert not quarantine_finished.is_set()

        with pytest.raises(AgentNotActiveError):
            executor.execute("runtime-B-001", {"message": "new work"})

        release_handler.set()

        execution_thread.join(timeout=3)
        quarantine_thread.join(timeout=3)

        assert not execution_thread.is_alive()
        assert not quarantine_thread.is_alive()
        assert execution_errors == []
        assert quarantine_errors == []
        assert quarantine_finished.is_set()

    finally:
        release_handler.set()
        execution_thread.join(timeout=3)
        if quarantine_thread.ident is not None:
            quarantine_thread.join(timeout=3)
        registry.close()

    restored = AgentRegistry(database_path=database_path)
    try:
        assert (
            restored.get("runtime-B-001").status
            == AgentStatus.QUARANTINED
        )
    finally:
        restored.close()
