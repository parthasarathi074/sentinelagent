from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from run_live_runtime import seed_missing_agents  # noqa: E402
from run_audited_runtime import AuditedLocalSentinelRuntime  # noqa: E402
from sentinelagent.interaction_store import InteractionStore  # noqa: E402
from sentinelagent.models import EdgeDecision  # noqa: E402
from sentinelagent.persistent_audit import PersistentAuditTrail  # noqa: E402
from sentinelagent.registry import AgentRegistry  # noqa: E402


@pytest.fixture
def audited_interaction_runtime(tmp_path):
    registry = AgentRegistry(database_path=tmp_path / "registry.sqlite3")
    audit = PersistentAuditTrail(tmp_path / "audit.sqlite3")
    store = InteractionStore(
        tmp_path / "interactions.sqlite3",
        encryption_key=bytes(range(32)),
        key_id="test-key-v1",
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


def test_runtime_executes_agent_interaction_through_both_edges_and_audits_it(
    audited_interaction_runtime,
):
    runtime, store, audit = audited_interaction_runtime

    result = runtime.submit_agent_interaction(
        "runtime-A-001",
        "runtime-B-001",
        {
            "message": "  verify   this message  ",
            "apiKey": "never-store-this-in-plaintext",
        },
        requested_permission="message:send",
        request_id="runtime-interaction-001",
        trace_id="runtime-interaction-trace-001",
    )

    assert result.request_result.decision == EdgeDecision.ALLOW
    assert result.response_result is not None
    assert result.response_result.decision == EdgeDecision.ALLOW
    assert result.response_payload == {
        "validation_status": "VALID",
        "issues": [],
        "message": "verify this message",
        "checks": ["message_present", "message_non_empty"],
    }
    assert result.request_snapshot_hash is not None
    assert result.response_snapshot_hash is not None

    stored = store.list_interactions(limit=10)
    assert len(stored) == 1
    assert stored[0]["request_id"] == "runtime-interaction-001"

    edge_audits = [
        row
        for row in audit.list_recent()
        if row["event_type"] == "EDGE_AUTHORIZATION"
    ]
    assert {row["request_id"] for row in edge_audits} == {
        "runtime-interaction-001",
        "runtime-interaction-001:response",
    }
    assert runtime.pipeline.event_stream.size() == 2
    assert audit.verify_integrity()


def test_runtime_preserves_denied_interaction_without_executing_target(
    audited_interaction_runtime,
):
    runtime, store, audit = audited_interaction_runtime

    result = runtime.submit_agent_interaction(
        "runtime-A-001",
        "runtime-B-001",
        {"message": "unauthorized attempt"},
        requested_permission="admin:grant",
        request_id="runtime-interaction-denied",
        trace_id="runtime-interaction-denied-trace",
    )

    assert result.request_result.decision == EdgeDecision.DENY
    assert result.response_result is None
    assert result.response_payload is None
    assert len(store.list_interactions(limit=10)) == 1
    assert runtime.pipeline.event_stream.size() == 1

    records = audit.list_recent()
    assert len(records) == 1
    assert records[0]["event_type"] == "EDGE_AUTHORIZATION"
    assert records[0]["decision"] == "DENY"


def test_runtime_supports_the_reverse_agent_direction(
    audited_interaction_runtime,
):
    runtime, store, audit = audited_interaction_runtime

    result = runtime.submit_agent_interaction(
        "runtime-B-001",
        "runtime-A-001",
        {"message": "  normalize   this  "},
        requested_permission="validation:execute",
        action="SUBMIT_MESSAGE",
        request_id="runtime-interaction-reverse",
        trace_id="runtime-interaction-reverse-trace",
    )

    assert result.request_result.decision == EdgeDecision.ALLOW
    assert result.response_result is not None
    assert result.response_result.decision == EdgeDecision.ALLOW
    assert result.response_payload == {
        "status": "INGESTED",
        "message": "normalize this",
    }
    assert len(store.list_interactions(limit=10)) == 1
    assert audit.verify_integrity()


def test_runtime_does_not_enable_interactions_without_encrypted_store(tmp_path):
    registry = AgentRegistry(database_path=tmp_path / "registry.sqlite3")
    audit = PersistentAuditTrail(tmp_path / "audit.sqlite3")
    seed_missing_agents(registry, ROOT / "config" / "local-agents.example.json")
    runtime = AuditedLocalSentinelRuntime(registry, audit)

    try:
        with pytest.raises(RuntimeError, match="interactions are disabled"):
            runtime.submit_agent_interaction(
                "runtime-A-001",
                "runtime-B-001",
                {"message": "must not run"},
                requested_permission="message:send",
            )
    finally:
        audit.close()
        registry.close()


def test_runtime_restarts_cleanly_when_existing_agents_are_contained(tmp_path):
    registry = AgentRegistry(database_path=tmp_path / "registry.sqlite3")
    audit = PersistentAuditTrail(tmp_path / "audit.sqlite3")
    store = InteractionStore(
        tmp_path / "interactions.sqlite3",
        encryption_key=bytes(range(32)),
        key_id="contained-restart-key",
    )
    seed_missing_agents(registry, ROOT / "config" / "local-agents.example.json")
    registry.mark_suspicious("runtime-A-001")

    runtime = AuditedLocalSentinelRuntime(
        registry,
        audit,
        interaction_store=store,
    )
    try:
        assert runtime.interaction_gateway is None
        with pytest.raises(RuntimeError, match="interactions are disabled"):
            runtime.submit_agent_interaction(
                "runtime-A-001",
                "runtime-B-001",
                {"message": "must fail closed"},
                requested_permission="message:send",
            )
    finally:
        runtime.close()
        store.close()
        audit.close()
        registry.close()


def test_runtime_starts_cleanly_for_external_v1_agents_with_interaction_store(tmp_path):
    registry = AgentRegistry(database_path=tmp_path / "registry.sqlite3")
    audit = PersistentAuditTrail(tmp_path / "audit.sqlite3")
    store = InteractionStore(
        tmp_path / "interactions.sqlite3",
        encryption_key=bytes(range(32)),
        key_id="external-v1-key",
    )
    seed_missing_agents(registry, ROOT / "config" / "personal-ai-agents.example.json")

    runtime = AuditedLocalSentinelRuntime(
        registry,
        audit,
        interaction_store=store,
        external_runtime_secrets={"runtime-command-centre": "secret-cc-0123456789abcdef"},
        external_grants_database_path=tmp_path / "grants.sqlite3",
    )
    try:
        assert runtime.external_action_service is not None
        assert runtime.interaction_gateway is None
        with pytest.raises(RuntimeError, match="interactions are disabled"):
            runtime.submit_agent_interaction(
                "runtime-command-centre",
                "runtime-computer-agent",
                {"message": "must stay disabled"},
                requested_permission="message:send",
            )
    finally:
        runtime.close()
        store.close()
        audit.close()
        registry.close()
