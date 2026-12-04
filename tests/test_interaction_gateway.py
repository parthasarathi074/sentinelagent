from __future__ import annotations

import pytest

from sentinelagent.agent_runtime import AgentExecutor
from sentinelagent.edge import SentinelEdge
from sentinelagent.interaction_gateway import (
    InteractionFailureRecordingError,
    InteractionGateway,
)
from sentinelagent.models import AgentRecord, EdgeDecision, EdgeRequest
from sentinelagent.registry import AgentRegistry
from sentinelagent.temporary_agents import validator_agent_handler


AGENT_PAIR = ("runtime-A-001", "runtime-B-001")


@pytest.fixture
def system():
    registry = AgentRegistry()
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

    events = []
    calls = []
    executor = AgentExecutor(registry)

    def handler(request):
        calls.append(request)
        return validator_agent_handler(request)

    executor.register_handler("runtime-B-001", handler)
    edge = SentinelEdge(registry, event_sink=events.append)

    gateway = InteractionGateway(
        edge,
        executor,
        response_permissions={
            AGENT_PAIR: "validation:execute",
        },
        interaction_event_sink=events.append,
    )

    yield registry, gateway, edge, executor, events, calls
    registry.close()


def make_request(permission="message:send", payload_hash=None):
    return EdgeRequest(
        request_id="request-001",
        trace_id="trace-001",
        edge_id="edge-agent-A-agent-B",
        source_runtime_id="runtime-A-001",
        target_runtime_id="runtime-B-001",
        action="SEND_MESSAGE",
        requested_permission=permission,
        payload_hash=payload_hash,
    )


def test_successful_exchange_checks_both_directions(system):
    registry, gateway, edge, executor, events, calls = system

    result = gateway.exchange(
        make_request(),
        {"message": "Check this request"},
    )

    assert result.request_result.decision == EdgeDecision.ALLOW
    assert result.response_result.decision == EdgeDecision.ALLOW
    assert result.response_payload["validation_status"] == "VALID"
    assert result.response_payload["message"] == "Check this request"
    assert len(calls) == 1
    assert len(events) == 2


def test_denied_request_never_executes_target_handler(system):
    registry, gateway, edge, executor, events, calls = system

    result = gateway.exchange(
        make_request(permission="admin:grant"),
        {"message": "Unauthorized request"},
    )

    assert result.request_result.decision == EdgeDecision.DENY
    assert result.response_result is None
    assert result.response_payload is None
    assert calls == []
    assert len(events) == 1


def test_denied_response_is_not_delivered_to_source_agent(system):
    registry, gateway, edge, executor, events, calls = system

    blocked_gateway = InteractionGateway(
        SentinelEdge(registry, event_sink=events.append),
        executor,
        response_permissions={
            AGENT_PAIR: "missing:permission",
        },
        interaction_event_sink=events.append,
    )

    result = blocked_gateway.exchange(
        make_request(),
        {"message": "Check this request"},
    )

    assert result.request_result.decision == EdgeDecision.ALLOW
    assert result.response_result.decision == EdgeDecision.DENY
    assert result.response_payload is None
    assert len(calls) == 1
    assert len(events) == 2


def test_response_uses_reverse_communication_direction(system):
    registry, gateway, edge, executor, events, calls = system

    gateway.exchange(make_request(), {"message": "Check this request"})
    response_event = events[1]

    assert response_event["source_agent"]["runtime_id"] == "runtime-B-001"
    assert response_event["target_agent"]["runtime_id"] == "runtime-A-001"
    assert response_event["trace_id"] == "trace-001"
    assert response_event["edge_id"] == "edge-agent-A-agent-B"


def test_mismatched_request_payload_hash_is_rejected_before_execution(system):
    registry, gateway, edge, executor, events, calls = system

    with pytest.raises(ValueError, match="does not match"):
        gateway.exchange(
            make_request(payload_hash="incorrect-hash"),
            {"message": "Check this request"},
        )

    assert calls == []
    assert events == []


def test_matching_request_payload_hash_is_accepted(system):
    registry, gateway, edge, executor, events, calls = system

    payload = {"message": "Check this request"}
    payload_hash = gateway._payload_hash(payload)

    result = gateway.exchange(
        make_request(payload_hash=payload_hash),
        payload,
    )

    assert result.request_result.decision == EdgeDecision.ALLOW
    assert result.response_result.decision == EdgeDecision.ALLOW


def test_missing_trusted_agent_pair_is_rejected_before_execution(system):
    registry, gateway, edge, executor, events, calls = system

    unconfigured_gateway = InteractionGateway(
        edge,
        executor,
        response_permissions={
            ("unknown-A", "unknown-B"): "validation:execute",
        },
        interaction_event_sink=events.append,
    )

    with pytest.raises(ValueError, match="no trusted response permission"):
        unconfigured_gateway.exchange(
            make_request(),
            {"message": "Check this request"},
        )

    assert calls == []
    assert events == []


def test_empty_configured_response_permission_is_rejected(system):
    registry, gateway, edge, executor, events, calls = system

    with pytest.raises(ValueError, match="non-empty strings"):
        InteractionGateway(
            edge,
            executor,
            response_permissions={
                AGENT_PAIR: " ",
            },
            interaction_event_sink=events.append,
        )

    assert calls == []
    assert events == []


def test_external_configuration_changes_do_not_change_trusted_permission(system):
    registry, gateway, edge, executor, events, calls = system

    permissions = {
        AGENT_PAIR: "validation:execute",
    }

    configured_gateway = InteractionGateway(
        edge,
        executor,
        response_permissions=permissions,
        interaction_event_sink=events.append,
    )

    permissions[AGENT_PAIR] = "missing:permission"

    result = configured_gateway.exchange(
        make_request(),
        {"message": "Check this request"},
    )

    assert result.response_result.decision == EdgeDecision.ALLOW
    assert result.response_payload is not None


def test_handler_exception_creates_safe_failure_event(system):
    registry, gateway, edge, executor, events, calls = system

    failing_executor = AgentExecutor(registry)

    def failing_handler(request):
        raise RuntimeError("Sensitive internal error text")

    failing_executor.register_handler("runtime-B-001", failing_handler)

    failing_gateway = InteractionGateway(
        edge,
        failing_executor,
        response_permissions={
            AGENT_PAIR: "validation:execute",
        },
        interaction_event_sink=events.append,
    )

    with pytest.raises(RuntimeError, match="Sensitive internal error text"):
        failing_gateway.exchange(
            make_request(),
            {"message": "Sensitive request body"},
        )

    assert len(events) == 2
    failure = events[1]

    assert failure["event_type"] == "AGENT_EXECUTION_FAILED"
    assert failure["failure_stage"] == "AGENT_EXECUTION"
    assert failure["failure_type"] == "RuntimeError"
    assert failure["request_id"] == "request-001"
    assert failure["trace_id"] == "trace-001"
    assert failure["source_agent"]["runtime_id"] == "runtime-A-001"
    assert failure["target_agent"]["runtime_id"] == "runtime-B-001"
    assert "Sensitive internal error text" not in repr(failure)
    assert "Sensitive request body" not in repr(failure)


def test_timeout_exception_creates_timeout_event(system):
    registry, gateway, edge, executor, events, calls = system

    timeout_executor = AgentExecutor(registry)

    def timeout_handler(request):
        raise TimeoutError("Internal timeout details")

    timeout_executor.register_handler("runtime-B-001", timeout_handler)

    timeout_gateway = InteractionGateway(
        edge,
        timeout_executor,
        response_permissions={
            AGENT_PAIR: "validation:execute",
        },
        interaction_event_sink=events.append,
    )

    with pytest.raises(TimeoutError):
        timeout_gateway.exchange(
            make_request(),
            {"message": "Check this request"},
        )

    assert len(events) == 2
    assert events[1]["event_type"] == "AGENT_EXECUTION_TIMEOUT"
    assert events[1]["failure_type"] == "TimeoutError"
    assert "Internal timeout details" not in repr(events[1])


def test_response_serialization_failure_is_recorded(system):
    registry, gateway, edge, executor, events, calls = system

    invalid_executor = AgentExecutor(registry)
    invalid_executor.register_handler(
        "runtime-B-001",
        lambda request: {"invalid": {1, 2, 3}},
    )

    invalid_gateway = InteractionGateway(
        edge,
        invalid_executor,
        response_permissions={
            AGENT_PAIR: "validation:execute",
        },
        interaction_event_sink=events.append,
    )

    with pytest.raises(TypeError):
        invalid_gateway.exchange(
            make_request(),
            {"message": "Check this request"},
        )

    assert events[-1]["event_type"] == "AGENT_RESPONSE_SERIALIZATION_FAILED"
    assert events[-1]["failure_stage"] == "RESPONSE_SERIALIZATION"


def test_failure_recording_error_is_not_silenced(system):
    registry, gateway, edge, executor, events, calls = system

    failing_executor = AgentExecutor(registry)

    def failing_handler(request):
        raise RuntimeError("Agent failed")

    failing_executor.register_handler("runtime-B-001", failing_handler)

    def failing_event_sink(event):
        raise OSError("Storage unavailable")

    failing_gateway = InteractionGateway(
        edge,
        failing_executor,
        response_permissions={
            AGENT_PAIR: "validation:execute",
        },
        interaction_event_sink=failing_event_sink,
    )

    with pytest.raises(InteractionFailureRecordingError):
        failing_gateway.exchange(
            make_request(),
            {"message": "Check this request"},
        )

    # The initial Sentinel Edge request was recorded, but failure
    # persistence failed. No successful response was produced.
    assert len(events) == 1


def test_caller_cannot_override_response_permission(system):
    registry, gateway, edge, executor, events, calls = system

    with pytest.raises(TypeError):
        gateway.exchange(
            make_request(),
            {"message": "Check this request"},
            response_permission="missing:permission",
        )

    assert calls == []
    assert events == []


def test_empty_response_permission_configuration_is_rejected(system):
    registry, gateway, edge, executor, events, calls = system

    with pytest.raises(ValueError, match="must not be empty"):
        InteractionGateway(
            edge,
            executor,
            response_permissions={},
            interaction_event_sink=events.append,
        )

def test_gateway_persists_request_and_response_before_delivery(system, tmp_path):
    from sentinelagent.interaction_store import InteractionStore

    registry, gateway, edge, executor, events, calls = system

    store = InteractionStore(
        tmp_path / "gateway-interactions.sqlite3",
        encryption_key=bytes(range(32)),
        key_id="gateway-test-v1",
    )

    try:
        integrated_gateway = InteractionGateway(
            edge,
            executor,
            response_permissions={
                AGENT_PAIR: "validation:execute",
            },
            interaction_event_sink=events.append,
            interaction_store=store,
        )

        payload = {
            "message": "Check this request",
            "apiKey": "SECRET_API_KEY",
        }
        transport_hash = integrated_gateway._payload_hash(payload)

        result = integrated_gateway.exchange(
            make_request(payload_hash=transport_hash),
            payload,
        )

        stored = store.get_interaction("request-001")

        assert result.request_result.decision == EdgeDecision.ALLOW
        assert result.response_result.decision == EdgeDecision.ALLOW
        assert result.response_payload["validation_status"] == "VALID"

        assert result.request_snapshot_hash == stored["request_hash"]
        assert result.response_snapshot_hash == stored["response_hash"]

        assert stored["request_payload"]["apiKey"] == "[REDACTED]"
        assert stored["request_payload"]["message"] == "Check this request"
        assert stored["response_payload"]["validation_status"] == "VALID"

        # The Edge event identifies the actual transport payload.
        assert events[0]["payload_hash"] == transport_hash

        # The encrypted store identifies the redacted stored snapshot.
        assert stored["request_hash"] != transport_hash

    finally:
        store.close()


def test_denied_request_is_stored_without_executing_agent(system, tmp_path):
    from sentinelagent.interaction_store import InteractionStore

    registry, gateway, edge, executor, events, calls = system

    store = InteractionStore(
        tmp_path / "denied-request.sqlite3",
        encryption_key=bytes(range(32)),
        key_id="gateway-test-v1",
    )

    try:
        integrated_gateway = InteractionGateway(
            edge,
            executor,
            response_permissions={
                AGENT_PAIR: "validation:execute",
            },
            interaction_event_sink=events.append,
            interaction_store=store,
        )

        result = integrated_gateway.exchange(
            make_request(permission="admin:grant"),
            {"message": "Unauthorized request"},
        )

        stored = store.get_interaction("request-001")

        assert result.request_result.decision == EdgeDecision.DENY
        assert result.response_payload is None
        assert stored["request_payload"]["message"] == "Unauthorized request"
        assert stored["response_payload"] is None
        assert calls == []

    finally:
        store.close()


def test_blocked_response_remains_encrypted_for_investigation(system, tmp_path):
    from sentinelagent.interaction_store import InteractionStore

    registry, gateway, edge, executor, events, calls = system

    store = InteractionStore(
        tmp_path / "blocked-response.sqlite3",
        encryption_key=bytes(range(32)),
        key_id="gateway-test-v1",
    )

    try:
        integrated_gateway = InteractionGateway(
            edge,
            executor,
            response_permissions={
                AGENT_PAIR: "missing:permission",
            },
            interaction_event_sink=events.append,
            interaction_store=store,
        )

        result = integrated_gateway.exchange(
            make_request(),
            {"message": "Check this request"},
        )

        stored = store.get_interaction("request-001")

        assert result.request_result.decision == EdgeDecision.ALLOW
        assert result.response_result.decision == EdgeDecision.DENY
        assert result.response_payload is None

        # The response is retained but never delivered to Agent A.
        assert stored["response_payload"]["validation_status"] == "VALID"
        assert result.response_snapshot_hash == stored["response_hash"]

    finally:
        store.close()


def test_request_storage_failure_prevents_agent_execution(system, tmp_path):
    from sentinelagent.interaction_store import InteractionStore

    registry, gateway, edge, executor, events, calls = system

    store = InteractionStore(
        tmp_path / "request-storage-failure.sqlite3",
        encryption_key=bytes(range(32)),
        key_id="gateway-test-v1",
    )

    def fail_store_request(**kwargs):
        raise OSError("Simulated storage failure")

    store.store_request = fail_store_request

    try:
        integrated_gateway = InteractionGateway(
            edge,
            executor,
            response_permissions={
                AGENT_PAIR: "validation:execute",
            },
            interaction_event_sink=events.append,
            interaction_store=store,
        )

        with pytest.raises(OSError, match="Simulated storage failure"):
            integrated_gateway.exchange(
                make_request(),
                {"message": "Check this request"},
            )

        assert calls == []
        assert len(events) == 1
        assert events[0]["event_type"] == "INTERACTION_STORAGE_FAILED"
        assert events[0]["failure_stage"] == "REQUEST_STORAGE"

    finally:
        store.close()


def test_response_storage_failure_prevents_response_delivery(system, tmp_path):
    from sentinelagent.interaction_store import InteractionStore

    registry, gateway, edge, executor, events, calls = system

    store = InteractionStore(
        tmp_path / "response-storage-failure.sqlite3",
        encryption_key=bytes(range(32)),
        key_id="gateway-test-v1",
    )

    original_store_response = store.store_response

    def fail_store_response(request_id, response_payload):
        raise OSError("Simulated response storage failure")

    store.store_response = fail_store_response

    try:
        integrated_gateway = InteractionGateway(
            edge,
            executor,
            response_permissions={
                AGENT_PAIR: "validation:execute",
            },
            interaction_event_sink=events.append,
            interaction_store=store,
        )

        with pytest.raises(OSError, match="response storage failure"):
            integrated_gateway.exchange(
                make_request(),
                {"message": "Check this request"},
            )

        assert len(calls) == 1

        # Initial request authorization and the storage failure are recorded.
        assert len(events) == 2
        assert events[0]["event_type"] == "INTER_AGENT_REQUEST"
        assert events[1]["event_type"] == "INTERACTION_STORAGE_FAILED"
        assert events[1]["failure_stage"] == "RESPONSE_STORAGE"

        # Response storage failed, so the reverse Edge check never occurred.
        assert store.get_interaction("request-001")["response_payload"] is None

    finally:
        store.store_response = original_store_response
        store.close()
