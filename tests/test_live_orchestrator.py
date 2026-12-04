from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from run_live_runtime import seed_missing_agents  # noqa: E402
from run_audited_runtime import AuditedLocalSentinelRuntime  # noqa: E402
from sentinelagent.interaction_store import InteractionStore  # noqa: E402
from sentinelagent.persistent_audit import PersistentAuditTrail  # noqa: E402
from sentinelagent.registry import AgentRegistry  # noqa: E402


@pytest.fixture
def live_workflow_runtime(tmp_path):
    registry = AgentRegistry(database_path=tmp_path / "registry.sqlite3")
    audit = PersistentAuditTrail(tmp_path / "audit.sqlite3")
    store = InteractionStore(
        tmp_path / "interactions.sqlite3",
        encryption_key=bytes(range(32)),
        key_id="workflow-test-key-v1",
    )
    seed_missing_agents(registry, ROOT / "config" / "local-agents.example.json")
    runtime = AuditedLocalSentinelRuntime(
        registry,
        audit,
        interaction_store=store,
    )

    yield runtime, store, audit

    store.close()
    audit.close()
    registry.close()


def test_live_message_workflow_uses_ingest_gateway_and_validator(live_workflow_runtime):
    runtime, store, audit = live_workflow_runtime

    result = runtime.run_message_workflow(
        "  inspect   this   message  ",
        request_id="workflow-request-001",
        trace_id="workflow-trace-001",
    )

    assert result.accepted is True
    assert result.ingest_result == {
        "status": "INGESTED",
        "message": "inspect this message",
    }
    assert result.validation_result == {
        "validation_status": "VALID",
        "issues": [],
        "message": "inspect this message",
        "checks": ["message_present", "message_non_empty"],
    }

    stored = store.list_interactions(limit=10)
    assert len(stored) == 1
    assert stored[0]["request_id"] == "workflow-request-001"
    assert stored[0]["request_hash"] is not None
    assert stored[0]["response_hash"] is not None

    edge_records = [
        row for row in audit.list_recent()
        if row["event_type"] == "EDGE_AUTHORIZATION"
    ]
    assert {row["request_id"] for row in edge_records} == {
        "workflow-request-001",
        "workflow-request-001:response",
    }
    assert runtime.pipeline.event_stream.size() == 2
    assert audit.verify_integrity()


def test_rejected_ingress_message_does_not_reach_validator(live_workflow_runtime):
    runtime, store, audit = live_workflow_runtime

    result = runtime.run_message_workflow("   ", request_id="workflow-empty-001")

    assert result.accepted is False
    assert result.ingest_result["status"] == "REJECTED"
    assert result.interaction_result is None
    assert store.list_interactions(limit=10) == []
    assert runtime.pipeline.event_stream.size() == 0
    assert audit.list_recent() == []



def test_workflow_is_disabled_without_encrypted_interaction_store(tmp_path):
    registry = AgentRegistry(database_path=tmp_path / "registry.sqlite3")
    audit = PersistentAuditTrail(tmp_path / "audit.sqlite3")
    try:
        seed_missing_agents(registry, ROOT / "config" / "local-agents.example.json")
        runtime = AuditedLocalSentinelRuntime(registry, audit)
        with pytest.raises(RuntimeError, match="workflows are disabled"):
            runtime.run_message_workflow("must not execute")
    finally:
        audit.close()
        registry.close()
