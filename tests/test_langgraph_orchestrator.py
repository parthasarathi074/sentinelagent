from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from run_audited_runtime import AuditedLocalSentinelRuntime  # noqa: E402
from run_live_runtime import seed_missing_agents  # noqa: E402
from sentinelagent.agent_runtime import AgentExecutor  # noqa: E402
from sentinelagent.edge import SentinelEdge  # noqa: E402
from sentinelagent.interaction_gateway import InteractionGateway  # noqa: E402
from sentinelagent.interaction_store import InteractionStore  # noqa: E402
from sentinelagent.langgraph_orchestrator import (  # noqa: E402
    LangGraphAgentOrchestrator,
    OrchestrationInputError,
    WorkflowCancelledError,
)
from sentinelagent.models import AgentRecord, EdgeDecision  # noqa: E402
from sentinelagent.orchestrator import LocalAgentOrchestrator  # noqa: E402
from sentinelagent.persistent_audit import PersistentAuditTrail  # noqa: E402
from sentinelagent.registry import AgentRegistry  # noqa: E402
from sentinelagent.runtime_server import LocalSentinelRuntime  # noqa: E402
from sentinelagent.temporary_agents import (  # noqa: E402
    ingest_agent_handler,
    validator_agent_handler,
)


def _make_runtime(tmp_path: Path, **runtime_kwargs):
    registry = AgentRegistry(database_path=tmp_path / "registry.sqlite3")
    audit = PersistentAuditTrail(tmp_path / "audit.sqlite3")
    store = InteractionStore(
        tmp_path / "interactions.sqlite3",
        encryption_key=bytes(range(32)),
        key_id="lg-test-key",
    )
    seed_missing_agents(registry, ROOT / "config" / "local-agents.example.json")
    runtime = AuditedLocalSentinelRuntime(
        registry,
        audit,
        interaction_store=store,
        **runtime_kwargs,
    )
    return runtime, registry, audit, store


def test_langgraph_orchestrator_successful_workflow_and_event_correlation(tmp_path):
    orchestration_events: list[dict] = []
    runtime, registry, audit, store = _make_runtime(
        tmp_path,
        orchestration_event_sink=orchestration_events.append,
    )
    try:
        assert isinstance(runtime.agent_orchestrator, LangGraphAgentOrchestrator)
        result = runtime.run_message_workflow(
            "  hello   langgraph  ",
            request_id="lg-req-001",
            trace_id="lg-trace-001",
        )
        assert result.accepted is True
        assert result.validation_result == {
            "validation_status": "VALID",
            "issues": [],
            "message": "hello langgraph",
            "checks": ["message_present", "message_non_empty"],
        }

        event_types = [ev["event_type"] for ev in orchestration_events]
        assert event_types == [
            "ORCHESTRATION_TASK_INITIATED",
            "ORCHESTRATION_AGENT_SELECTED",
            "ORCHESTRATION_INGEST_COMPLETED",
            "ORCHESTRATION_INTERACTION_EXECUTED",
            "ORCHESTRATION_WORKFLOW_FINISHED",
        ]
        workflow_ids = {ev["workflow_id"] for ev in orchestration_events}
        assert len(workflow_ids) == 1
        assert all(ev["trace_id"] == "lg-trace-001" for ev in orchestration_events)
        assert all(ev["request_id"] == "lg-req-001" for ev in orchestration_events)

        selected = orchestration_events[1]
        assert selected["source_agent"] == {
            "logical_id": "agent-A",
            "runtime_id": "runtime-A-001",
        }
        assert selected["target_agent"] == {
            "logical_id": "agent-B",
            "runtime_id": "runtime-B-001",
        }
        assert len(store.list_interactions(limit=10)) == 1
        assert audit.verify_integrity()
    finally:
        runtime.close()
        store.close()
        audit.close()
        registry.close()


def test_langgraph_orchestrator_prevents_gateway_bypass_and_blocks_unauthorized(tmp_path):
    registry = AgentRegistry()
    registry.register(
        AgentRecord(
            logical_agent_id="agent-A",
            runtime_agent_id="runtime-A-001",
            role="ingest",
            version="1.0",
            permissions={"message:send"},
            allowed_targets=set(),  # agent-B is NOT an allowed target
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

    executor = AgentExecutor(registry)
    executor.register_handler("runtime-A-001", ingest_agent_handler)
    target_calls = []
    executor.register_handler(
        "runtime-B-001",
        lambda req: (target_calls.append(req), validator_agent_handler(req))[1],
    )
    edge_events = []
    orch_events = []
    edge = SentinelEdge(registry, event_sink=edge_events.append)
    gateway = InteractionGateway(
        edge,
        executor,
        response_permissions={("runtime-A-001", "runtime-B-001"): "validation:execute"},
        interaction_event_sink=edge_events.append,
    )

    def submitter(source_id, target_id, payload, **kwargs):
        from sentinelagent.models import EdgeRequest

        req = EdgeRequest(
            request_id=kwargs["request_id"],
            trace_id=kwargs["trace_id"],
            edge_id=kwargs.get("edge_id") or "edge-agent-A-agent-B",
            source_runtime_id=source_id,
            target_runtime_id=target_id,
            action=kwargs.get("action", "SEND_MESSAGE"),
            requested_permission=kwargs["requested_permission"],
        )
        return gateway.exchange(req, payload)

    orchestrator = LangGraphAgentOrchestrator(
        registry,
        executor,
        submitter,
        orchestration_event_sink=orch_events.append,
    )
    try:
        result = orchestrator.run_message_workflow(
            "unauthorized target attempt",
            request_id="unauth-req-001",
            trace_id="unauth-trace-001",
        )
        assert result.accepted is False
        assert result.interaction_result is not None
        assert result.interaction_result.request_result.decision == EdgeDecision.DENY
        assert "Target not authorized" in result.interaction_result.request_result.reason
        assert target_calls == []
        assert len(edge_events) == 1
        assert edge_events[0]["decision"] == "DENY"
        assert orch_events[-1]["status"] == "DENIED"
    finally:
        orchestrator.close()
        registry.close()


def test_langgraph_orchestrator_handles_agent_failure_without_losing_events(tmp_path):
    orch_events: list[dict] = []
    runtime, registry, audit, store = _make_runtime(
        tmp_path,
        orchestration_event_sink=orch_events.append,
    )
    try:
        runtime.agent_executor.unregister_handler("runtime-B-001")

        def failing_validator(_req):
            raise RuntimeError("validator crashed")

        runtime.agent_executor.register_handler("runtime-B-001", failing_validator)

        with pytest.raises(RuntimeError, match="validator crashed"):
            runtime.run_message_workflow(
                "trigger failure",
                request_id="fail-req-001",
                trace_id="fail-trace-001",
            )

        assert any(ev["event_type"] == "ORCHESTRATION_STEP_FAILED" for ev in orch_events)
        assert any(ev["event_type"] == "ORCHESTRATION_WORKFLOW_FINISHED" for ev in orch_events)
        assert any(
            row["event_type"] == "AGENT_EXECUTION_FAILED" and row["trace_id"] == "fail-trace-001"
            for row in audit.list_recent()
        )
        assert audit.verify_integrity()
    finally:
        runtime.close()
        store.close()
        audit.close()
        registry.close()


def test_langgraph_orchestrator_retries_transient_failure_preserving_trace(tmp_path):
    orch_events: list[dict] = []
    runtime, registry, audit, store = _make_runtime(
        tmp_path,
        orchestration_event_sink=orch_events.append,
        orchestrator_max_retries=2,
    )
    try:
        attempts = {"count": 0}

        def flaky_validator(req):
            attempts["count"] += 1
            if attempts["count"] == 1:
                raise TimeoutError("transient timeout")
            return validator_agent_handler(req)

        runtime.agent_executor.unregister_handler("runtime-B-001")
        runtime.agent_executor.register_handler("runtime-B-001", flaky_validator)

        result = runtime.run_message_workflow(
            "  retry   message  ",
            request_id="retry-req-001",
            trace_id="retry-trace-001",
        )
        assert result.accepted is True
        assert attempts["count"] == 2
        retry_events = [ev for ev in orch_events if ev["event_type"] == "ORCHESTRATION_STEP_RETRY"]
        assert len(retry_events) == 1
        assert retry_events[0]["trace_id"] == "retry-trace-001"
        assert retry_events[0]["request_id"] == "retry-req-001:retry-2"
        assert retry_events[0]["attempt"] == 2
        assert audit.verify_integrity()
    finally:
        runtime.close()
        store.close()
        audit.close()
        registry.close()


def test_langgraph_orchestrator_rejects_invalid_task_inputs(tmp_path):
    runtime, registry, audit, store = _make_runtime(tmp_path)
    try:
        with pytest.raises(OrchestrationInputError):
            runtime.run_message_workflow("hello", request_id="   ")
        with pytest.raises(OrchestrationInputError):
            runtime.run_message_workflow("hello", trace_id="")
        with pytest.raises(OrchestrationInputError):
            runtime.run_message_workflow(object())
        with pytest.raises(ValueError, match="orchestrator_backend"):
            LocalSentinelRuntime(registry, orchestrator_backend="invalid")
    finally:
        runtime.close()
        store.close()
        audit.close()
        registry.close()


def test_langgraph_orchestrator_supports_cancellation(tmp_path):
    orch_events: list[dict] = []
    runtime, registry, audit, store = _make_runtime(
        tmp_path,
        orchestration_event_sink=orch_events.append,
    )
    try:
        orch = runtime.agent_orchestrator
        assert isinstance(orch, LangGraphAgentOrchestrator)
        assert orch.cancel_workflow("wf-cancel-001") is True

        with pytest.raises(WorkflowCancelledError):
            orch.run_message_workflow(
                "should not run",
                workflow_id="wf-cancel-001",
                request_id="cancel-req-001",
                trace_id="cancel-trace-001",
            )
        assert store.list_interactions(limit=10) == []
        assert any(ev["event_type"] == "ORCHESTRATION_CANCELLED" for ev in orch_events)
    finally:
        runtime.close()
        store.close()
        audit.close()
        registry.close()


def test_langgraph_orchestrator_recovers_after_interruption_across_restart(tmp_path):
    checkpoint_db = tmp_path / "orchestrator-checkpoints.sqlite3"
    runtime1, registry1, audit1, store1 = _make_runtime(
        tmp_path,
        orchestrator_checkpoint_db=checkpoint_db,
    )
    try:
        runtime1.agent_executor.unregister_handler("runtime-B-001")
        runtime1.agent_executor.register_handler(
            "runtime-B-001",
            lambda _req: (_ for _ in ()).throw(TimeoutError("simulated crash before completion")),
        )
        with pytest.raises(TimeoutError, match="simulated crash"):
            runtime1.agent_orchestrator.run_message_workflow(
                "  recover   this  ",
                workflow_id="wf-recover-001",
                request_id="recover-req-001",
                trace_id="recover-trace-001",
            )
        saved = runtime1.agent_orchestrator.get_workflow_state("wf-recover-001")
        assert saved is not None
        assert saved["status"] == "FAILED"
        assert saved["trace_id"] == "recover-trace-001"
    finally:
        runtime1.close()
        store1.close()
        audit1.close()
        registry1.close()

    # Reopen completely fresh runtime/orchestrator against the same SQLite databases
    resumed_events: list[dict] = []
    runtime2, registry2, audit2, store2 = _make_runtime(
        tmp_path,
        orchestrator_checkpoint_db=checkpoint_db,
        orchestration_event_sink=resumed_events.append,
    )
    try:
        resumed = runtime2.agent_orchestrator.resume_workflow("wf-recover-001")
        assert resumed.accepted is True
        assert resumed.validation_result["message"] == "recover this"
        assert any(ev["event_type"] == "ORCHESTRATION_WORKFLOW_RESUMED" for ev in resumed_events)
        assert audit2.verify_integrity()
    finally:
        runtime2.close()
        store2.close()
        audit2.close()
        registry2.close()


def test_orchestrator_backend_is_configurable(tmp_path):
    runtime, registry, audit, store = _make_runtime(tmp_path, orchestrator_backend="local")
    try:
        assert isinstance(runtime.agent_orchestrator, LocalAgentOrchestrator)
        result = runtime.run_message_workflow("hello local")
        assert result.accepted is True
    finally:
        runtime.close()
        store.close()
        audit.close()
        registry.close()
