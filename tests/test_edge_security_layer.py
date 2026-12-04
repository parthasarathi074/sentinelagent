from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from run_audited_runtime import AuditedLocalSentinelRuntime  # noqa: E402
from run_live_runtime import seed_missing_agents  # noqa: E402
from sentinelagent.agent_runtime import AgentExecutor, GatewayBypassError  # noqa: E402
from sentinelagent.edge import SentinelEdge, compute_sender_token  # noqa: E402
from sentinelagent.interaction_store import InteractionStore  # noqa: E402
from sentinelagent.models import AgentRecord, EdgeDecision, EdgeRequest  # noqa: E402
from sentinelagent.persistent_audit import PersistentAuditTrail  # noqa: E402
from sentinelagent.registry import AgentRegistry  # noqa: E402
from sentinelagent.temporary_agents import validator_agent_handler  # noqa: E402


def _make_registry() -> AgentRegistry:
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


def _make_request(**overrides) -> EdgeRequest:
    defaults = {
        "request_id": "edge-sec-req-001",
        "trace_id": "edge-sec-trace-001",
        "edge_id": "edge-agent-A-agent-B",
        "source_runtime_id": "runtime-A-001",
        "target_runtime_id": "runtime-B-001",
        "action": "SEND_MESSAGE",
        "requested_permission": "message:send",
        "resource_id": "record-101",
        "source_logical_id": "agent-A",
        "target_logical_id": "agent-B",
    }
    defaults.update(overrides)
    return EdgeRequest(**defaults)


def test_valid_communication_populates_logical_edge_context():
    registry = _make_registry()
    events: list[dict] = []
    edge = SentinelEdge(registry, event_sink=events.append)
    try:
        result = edge.handle(_make_request())
        assert result.decision == EdgeDecision.ALLOW
        assert result.context is not None
        assert result.context.source_logical_id == "agent-A"
        assert result.context.target_logical_id == "agent-B"
        assert result.context.authorized is True
        assert result.context.policy_decision == EdgeDecision.ALLOW
        assert result.context.communication_outcome == "AUTHORIZED"
        assert result.context.operation == "SEND_MESSAGE"
        assert result.context.resource_id == "record-101"
        assert events[0]["logical_edge_context"]["edge_id"] == "edge-agent-A-agent-B"
        assert events[0]["authorization"]["allowed"] is True
        assert edge.get_edge_context("edge-sec-req-001") == result.context
    finally:
        edge.close()
        registry.close()


def test_invalid_and_spoofed_source_agent_rejected():
    registry = _make_registry()
    secret = b"0123456789abcdef0123456789abcdef"
    events: list[dict] = []
    edge = SentinelEdge(registry, event_sink=events.append, sender_auth_secret=secret)
    try:
        unknown = edge.handle(_make_request(request_id="req-unknown-src", source_runtime_id="missing"))
        assert unknown.decision == EdgeDecision.DENY
        assert "Unknown runtime agent" in unknown.reason

        spoofed = edge.handle(_make_request(request_id="req-spoof-src", source_logical_id="agent-Z"))
        assert spoofed.decision == EdgeDecision.DENY
        assert "spoofing" in spoofed.reason.lower()

        bad_hmac = edge.handle(_make_request(request_id="req-bad-hmac", sender_token="0" * 64))
        assert bad_hmac.decision == EdgeDecision.DENY
        assert "sender authentication token" in bad_hmac.reason.lower()

        good_req = _make_request(request_id="req-good-hmac")
        good_req.sender_token = compute_sender_token(good_req, secret)
        valid = edge.handle(good_req)
        assert valid.decision == EdgeDecision.ALLOW
    finally:
        edge.close()
        registry.close()


def test_invalid_and_mismatched_destination_agent_rejected():
    registry = _make_registry()
    edge = SentinelEdge(registry)
    try:
        unknown = edge.handle(_make_request(request_id="req-unknown-dst", target_runtime_id="missing-dst"))
        assert unknown.decision == EdgeDecision.DENY
        assert "Unknown runtime agent" in unknown.reason

        mismatch = edge.handle(_make_request(request_id="req-bad-dst-logical", target_logical_id="agent-X"))
        assert mismatch.decision == EdgeDecision.DENY
        assert "Target identity mismatch" in mismatch.reason
    finally:
        edge.close()
        registry.close()


def test_unauthorized_operation_denied_and_recorded():
    registry = _make_registry()
    events: list[dict] = []
    edge = SentinelEdge(registry, event_sink=events.append)
    try:
        res = edge.handle(_make_request(request_id="req-unauth-op", requested_permission="admin:destroy"))
        assert res.decision == EdgeDecision.DENY
        assert "Permission not granted" in res.reason
        assert res.context is not None
        assert res.context.authorized is False
        assert res.context.communication_outcome == "DENIED"
        assert events[0]["authorization"]["allowed"] is False
    finally:
        edge.close()
        registry.close()


def test_tampered_payload_rejected_before_execution(tmp_path):
    registry = _make_registry()
    audit = PersistentAuditTrail(tmp_path / "audit.sqlite3")
    store = InteractionStore(
        tmp_path / "interactions.sqlite3",
        encryption_key=bytes(range(32)),
        key_id="tamper-test",
    )
    runtime = AuditedLocalSentinelRuntime(registry, audit, interaction_store=store)
    try:
        req = EdgeRequest(
            request_id="req-tamper-001",
            trace_id="trace-tamper-001",
            edge_id="edge-agent-A-agent-B",
            source_runtime_id="runtime-A-001",
            target_runtime_id="runtime-B-001",
            action="SEND_MESSAGE",
            requested_permission="message:send",
            payload_hash="f" * 64,
        )
        with pytest.raises(ValueError, match="does not match"):
            runtime.interaction_gateway.exchange(req, {"message": "tampered"})
        assert store.list_interactions(limit=10) == []
    finally:
        runtime.close()
        store.close()
        audit.close()
        registry.close()


def test_duplicate_message_replay_blocked_and_persists_across_restart(tmp_path):
    registry = _make_registry()
    replay_db = tmp_path / "edge-replay.sqlite3"
    events: list[dict] = []
    edge1 = SentinelEdge(registry, event_sink=events.append, replay_database_path=replay_db)
    try:
        first = edge1.handle(_make_request(request_id="replay-req-001"))
        assert first.decision == EdgeDecision.ALLOW

        second = edge1.handle(_make_request(request_id="replay-req-001"))
        assert second.decision == EdgeDecision.DENY
        assert "Replay detected" in second.reason
        assert second.context is not None
        assert second.context.communication_outcome == "REPLAY_REJECTED"
        assert events[-1]["event_type"] == "POLICY_VIOLATION"
    finally:
        edge1.close()

    edge2 = SentinelEdge(registry, event_sink=events.append, replay_database_path=replay_db)
    try:
        replayed_after_restart = edge2.handle(_make_request(request_id="replay-req-001"))
        assert replayed_after_restart.decision == EdgeDecision.DENY
        assert "Replay detected" in replayed_after_restart.reason
    finally:
        edge2.close()
        registry.close()


def test_missing_correlation_fields_and_invalid_timestamp_denied():
    registry = _make_registry()
    edge = SentinelEdge(registry)
    try:
        for field_name in ("request_id", "trace_id", "edge_id"):
            res = edge.handle(_make_request(**{field_name: "   "}))
            assert res.decision == EdgeDecision.DENY
            assert field_name in res.reason

        bad_ts = edge.handle(_make_request(request_id="req-bad-ts", timestamp="not-a-timestamp"))
        assert bad_ts.decision == EdgeDecision.DENY
        assert "timestamp" in bad_ts.reason

        bad_attempt = edge.handle(_make_request(request_id="req-bad-attempt", attempt=0))
        assert bad_attempt.decision == EdgeDecision.DENY
        assert "attempt" in bad_attempt.reason
    finally:
        edge.close()
        registry.close()


def test_event_lineage_across_bidirectional_exchange_and_retries(tmp_path):
    registry = AgentRegistry(database_path=tmp_path / "registry.sqlite3")
    audit = PersistentAuditTrail(tmp_path / "audit.sqlite3")
    store = InteractionStore(
        tmp_path / "interactions.sqlite3",
        encryption_key=bytes(range(32)),
        key_id="lineage-test",
    )
    seed_missing_agents(registry, ROOT / "config" / "local-agents.example.json")
    runtime = AuditedLocalSentinelRuntime(
        registry,
        audit,
        interaction_store=store,
        orchestrator_max_retries=1,
    )
    try:
        calls = {"n": 0}

        def flaky_validator(req):
            calls["n"] += 1
            if calls["n"] == 1:
                raise TimeoutError("transient failure")
            return validator_agent_handler(req)

        runtime.agent_executor.unregister_handler("runtime-B-001")
        runtime.agent_executor.register_handler("runtime-B-001", flaky_validator)

        result = runtime.run_message_workflow(
            "  lineage   check  ",
            request_id="lineage-root-001",
            trace_id="lineage-trace-001",
        )
        assert result.accepted is True
        assert result.interaction_result is not None
        assert result.interaction_result.lineage == (
            "lineage-root-001:retry-2",
            "lineage-root-001:retry-2:response",
        )
        assert result.interaction_result.edge_context is not None
        assert result.interaction_result.edge_context.communication_outcome == "COMPLETED"

        lineage = runtime.pipeline.sentinel_edge.get_lineage("lineage-root-001")
        assert [item["event_id"] for item in lineage] == [
            "lineage-root-001",
            "lineage-root-001:retry-2",
            "lineage-root-001:retry-2:response",
        ]
        assert lineage[1]["parent_event_id"] == "lineage-root-001"
        assert lineage[2]["parent_event_id"] == "lineage-root-001:retry-2"
        assert all(item["root_event_id"] == "lineage-root-001" for item in lineage)
    finally:
        runtime.close()
        store.close()
        audit.close()
        registry.close()


def test_gateway_bypass_is_prevented_at_executor(tmp_path):
    registry = AgentRegistry(database_path=tmp_path / "registry.sqlite3")
    audit = PersistentAuditTrail(tmp_path / "audit.sqlite3")
    store = InteractionStore(
        tmp_path / "interactions.sqlite3",
        encryption_key=bytes(range(32)),
        key_id="bypass-test",
    )
    seed_missing_agents(registry, ROOT / "config" / "local-agents.example.json")
    runtime = AuditedLocalSentinelRuntime(registry, audit, interaction_store=store)
    try:
        assert runtime.agent_executor is not None
        with pytest.raises(GatewayBypassError, match="bypassing"):
            runtime.agent_executor.execute("runtime-B-001", {"message": "bypass attempt"})

        with pytest.raises(GatewayBypassError, match="token"):
            runtime.agent_executor.execute_authorized(
                "runtime-B-001",
                {"message": "forged token"},
                execution_token="forged-token",
            )

        # Single-use token issued for one runtime cannot be used for another or reused
        token = runtime.agent_executor.issue_execution_token("runtime-B-001", purpose="test")
        with pytest.raises(GatewayBypassError):
            runtime.agent_executor.execute_authorized(
                "runtime-A-001", {"message": "wrong agent"}, execution_token=token
            )

        direct_executor = AgentExecutor(registry, require_gateway_authorization=True)
        direct_executor.register_handler("runtime-B-001", validator_agent_handler)
        with pytest.raises(GatewayBypassError):
            direct_executor.execute("runtime-B-001", {"message": "direct call"})
    finally:
        runtime.close()
        store.close()
        audit.close()
        registry.close()
