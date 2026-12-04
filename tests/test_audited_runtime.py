from __future__ import annotations

import json
import sys
import pytest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from scripts.run_live_runtime import seed_missing_agents  # noqa: E402
from scripts.run_audited_runtime import AuditedLocalSentinelRuntime  # noqa: E402
from sentinelagent.persistent_audit import PersistentAuditTrail  # noqa: E402
from sentinelagent.registry import AgentRegistry  # noqa: E402
from sentinelagent.models import AgentStatus  # noqa: E402


def test_detection_restores_acknowledged_batches_without_replaying_actions(tmp_path):
    registry_path = tmp_path / "registry.sqlite3"
    audit_path = tmp_path / "audit.sqlite3"
    with AgentRegistry(database_path=registry_path) as registry, PersistentAuditTrail(
        audit_path
    ) as audit:
        seed_missing_agents(registry, ROOT / "config" / "local-agents.example.json")
        runtime = AuditedLocalSentinelRuntime(registry, audit, batch_size=1)
        request = {
            "trace_id": "restart-trace",
            "edge_id": "restart-edge",
            "source_runtime_id": "runtime-A-001",
            "target_runtime_id": "runtime-B-001",
            "action": "SEND_MESSAGE",
        }
        runtime.submit_edge_request({
            **request, "request_id": "completed", "requested_permission": "admin:delete"
        })
        runtime.pipeline.process_pending_events()
        runtime.submit_edge_request({
            **request, "request_id": "pending", "requested_permission": "message:send"
        })
        before = runtime.pipeline.snapshot()
        records = audit.list_recent()
        runtime.close()

    with AgentRegistry(database_path=registry_path) as registry, PersistentAuditTrail(
        audit_path
    ) as audit:
        runtime = AuditedLocalSentinelRuntime(registry, audit, batch_size=1)
        try:
            assert runtime.pipeline.snapshot() == before
            assert audit.list_recent() == records
            assert registry.get("runtime-A-001").status is AgentStatus.ACTIVE
            result = runtime.pipeline.process_pending_events()
            assert result["event_ids"] == ["pending"]
            assert result["authorization_denials"] == {"runtime-A-001": 1}
            assert runtime.pipeline.snapshot()["batches_processed"] == 2
        finally:
            runtime.close()


def test_allowed_and_denied_requests_appear_in_durable_audit(tmp_path):
    registry = AgentRegistry(database_path=tmp_path / "registry.sqlite3")
    audit = PersistentAuditTrail(tmp_path / "audit.sqlite3")
    seed_missing_agents(registry, ROOT / "config" / "local-agents.example.json")
    runtime = AuditedLocalSentinelRuntime(registry, audit, batch_size=10, max_wait_seconds=1.0)
    try:
        base = {
            "trace_id": "trace-test",
            "edge_id": "edge-agent-A-agent-B",
            "source_runtime_id": "runtime-A-001",
            "target_runtime_id": "runtime-B-001",
            "resource_id": "resource-test",
        }
        allowed = runtime.submit_edge_request({
            **base,
            "request_id": "audit-allow",
            "action": "SEND_MESSAGE",
            "requested_permission": "message:send",
        })
        denied = runtime.submit_edge_request({
            **base,
            "request_id": "audit-deny",
            "action": "DELETE_RECORD",
            "requested_permission": "admin:delete",
        })
        assert allowed["decision"] == "ALLOW"
        assert denied["decision"] == "DENY"
        records = audit.list_recent()
        assert [row["request_id"] for row in records[:2]] == ["audit-deny", "audit-allow"]
        assert records[0]["decision"] == "DENY"
        assert records[1]["decision"] == "ALLOW"
        assert runtime.dashboard_provider()["audit_trail_configured"] is True
        assert runtime.dashboard_provider()["audit_trail"][0]["request_id"] == "audit-deny"
        runtime.pipeline.micro_batch_processor.batch_size = 2
        result = runtime.pipeline.process_pending_events()
        assert result["event_ids"] == ["audit-allow", "audit-deny"]
        lifecycle = audit.list_recent()
        summary = lifecycle[0]
        assert summary["event_type"] == "BATCH_SECURITY_DECISIONS"
        assert summary["policy_decisions"]["runtime-A-001"]["risk_level"] in {
            "LOW", "MEDIUM", "HIGH"
        }
        assert lifecycle[1]["event_type"] == "BATCH_PROCESSING_SUCCEEDED"
        assert summary["batch_id"] == lifecycle[1]["batch_id"]
        assert audit.verify_integrity()
    finally:
        audit.close()
        registry.close()


def test_audit_excludes_arbitrary_payload_fields(tmp_path):
    registry = AgentRegistry(database_path=tmp_path / "registry.sqlite3")
    audit = PersistentAuditTrail(tmp_path / "audit.sqlite3")
    seed_missing_agents(registry, ROOT / "config" / "local-agents.example.json")
    runtime = AuditedLocalSentinelRuntime(registry, audit)
    try:
        payload = {
            "request_id": "audit-allowlist",
            "trace_id": "trace-test",
            "edge_id": "edge-agent-A-agent-B",
            "source_runtime_id": "runtime-A-001",
            "target_runtime_id": "runtime-B-001",
            "action": "SEND_MESSAGE",
            "requested_permission": "message:send",
            "resource_id": "resource-test",
            "secret": "do-not-record-this",
        }
        try:
            runtime.submit_edge_request(payload)
        except ValueError:
            # The runtime rejects extra keys; it should not audit the arbitrary
            # input value as part of a successful authorization record.
            pass
        assert all("secret" not in record for record in audit.list_recent())
        assert all("do-not-record-this" not in json.dumps(record) for record in audit.list_recent())
    finally:
        audit.close()
        registry.close()


def test_authorization_fails_closed_when_audit_write_fails(tmp_path, monkeypatch):
    registry = AgentRegistry(database_path=tmp_path / "registry.sqlite3")
    audit = PersistentAuditTrail(tmp_path / "audit.sqlite3")
    seed_missing_agents(registry, ROOT / "config" / "local-agents.example.json")
    runtime = AuditedLocalSentinelRuntime(registry, audit)

    def fail_record_in_transaction(connection, event):
        raise OSError("simulated audit database failure")

    monkeypatch.setattr(
    audit,
    "record_in_transaction",
    fail_record_in_transaction,
)

    payload = {
        "trace_id": "trace-audit-failure",
        "edge_id": "edge-agent-A-agent-B",
        "source_runtime_id": "runtime-A-001",
        "target_runtime_id": "runtime-B-001",
        "resource_id": "resource-test",
        "request_id": "audit-write-failure",
        "action": "SEND_MESSAGE",
        "requested_permission": "message:send",
    }

    try:
        with pytest.raises(OSError, match="simulated audit database failure"):
            runtime.submit_edge_request(payload)
    finally:
        audit.close()
        registry.close()


def test_error_audit_failure_does_not_hide_original_authorization_error(
    tmp_path, monkeypatch
):
    registry = AgentRegistry(database_path=tmp_path / "registry.sqlite3")
    audit = PersistentAuditTrail(tmp_path / "audit.sqlite3")
    seed_missing_agents(registry, ROOT / "config" / "local-agents.example.json")
    runtime = AuditedLocalSentinelRuntime(registry, audit)

    def fail_record(event):
        raise OSError("simulated audit database failure")

    monkeypatch.setattr(audit, "record", fail_record)

    try:
        with pytest.raises(ValueError, match="unknown"):
            runtime.submit_edge_request({"unknown_field": "invalid"})
    finally:
        audit.close()
        registry.close()
def test_interaction_failure_is_durably_stored_and_audited(tmp_path):
    from sentinelagent.models import utc_now

    registry = AgentRegistry(database_path=tmp_path / "registry.sqlite3")
    audit = PersistentAuditTrail(tmp_path / "audit.sqlite3")

    seed_missing_agents(
        registry,
        ROOT / "config" / "local-agents.example.json",
    )
    runtime = AuditedLocalSentinelRuntime(registry, audit)

    failure_event = {
        "event_id": "failure-event-001",
        "event_type": "AGENT_EXECUTION_FAILED",
        "schema_version": "1.0",
        "timestamp": utc_now(),
        "request_id": "failure-request-001",
        "trace_id": "failure-trace-001",
        "edge_id": "edge-agent-A-agent-B",
        "source_agent": {
            "runtime_id": "runtime-A-001",
        },
        "target_agent": {
            "runtime_id": "runtime-B-001",
        },
        "payload_hash": "example-payload-hash",
        "failure_stage": "AGENT_EXECUTION",
        "failure_type": "RuntimeError",
        "request_body": "SECRET_REQUEST_BODY",
        "exception_message": "SECRET_EXCEPTION_MESSAGE",
    }

    try:
        event_stream = runtime.pipeline.event_stream

        sequence = event_stream.publish(failure_event)

        assert sequence > 0
        assert event_stream.size() == 1

        records = audit.list_recent()
        assert len(records) == 1

        record = records[0]
        assert record["event_type"] == "AGENT_EXECUTION_FAILED"
        assert record["request_id"] == "failure-request-001"
        assert record["trace_id"] == "failure-trace-001"
        assert record["source_runtime_id"] == "runtime-A-001"
        assert record["target_runtime_id"] == "runtime-B-001"
        assert record["failure_stage"] == "AGENT_EXECUTION"
        assert record["failure_type"] == "RuntimeError"
        assert record["payload_hash"] == "example-payload-hash"

        serialized = json.dumps(records)
        assert "SECRET_REQUEST_BODY" not in serialized
        assert "SECRET_EXCEPTION_MESSAGE" not in serialized

        assert audit.verify_integrity()

    finally:
        audit.close()
        registry.close()


def test_interaction_failure_event_and_audit_are_atomic(
    tmp_path,
    monkeypatch,
):
    from sentinelagent.models import utc_now

    registry = AgentRegistry(database_path=tmp_path / "registry.sqlite3")
    audit = PersistentAuditTrail(tmp_path / "audit.sqlite3")

    seed_missing_agents(
        registry,
        ROOT / "config" / "local-agents.example.json",
    )
    runtime = AuditedLocalSentinelRuntime(registry, audit)

    def fail_record_in_transaction(connection, event):
        raise OSError("simulated failure audit write")

    monkeypatch.setattr(
        audit,
        "record_in_transaction",
        fail_record_in_transaction,
    )

    failure_event = {
        "event_id": "failure-event-atomic",
        "event_type": "AGENT_EXECUTION_TIMEOUT",
        "schema_version": "1.0",
        "timestamp": utc_now(),
        "request_id": "failure-request-atomic",
        "trace_id": "failure-trace-atomic",
        "edge_id": "edge-agent-A-agent-B",
        "source_agent": {
            "runtime_id": "runtime-A-001",
        },
        "target_agent": {
            "runtime_id": "runtime-B-001",
        },
        "payload_hash": "atomic-payload-hash",
        "failure_stage": "AGENT_EXECUTION",
        "failure_type": "TimeoutError",
    }

    try:
        event_stream = runtime.pipeline.event_stream

        with pytest.raises(OSError, match="simulated failure audit write"):
            event_stream.publish(failure_event)

        # The SQLite transaction must roll back both writes.
        assert event_stream.size() == 0
        assert audit.list_recent() == []
        assert audit.verify_integrity()

    finally:
        audit.close()
        registry.close()
