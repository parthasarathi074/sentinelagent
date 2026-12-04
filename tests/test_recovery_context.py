from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from run_live_runtime import seed_missing_agents  # noqa: E402
from run_audited_runtime import AuditedLocalSentinelRuntime  # noqa: E402
from sentinelagent.interaction_store import InteractionStore  # noqa: E402
from sentinelagent.models import AgentStatus  # noqa: E402
from sentinelagent.persistent_audit import PersistentAuditTrail  # noqa: E402
from sentinelagent.policy import PolicyAction, PolicyDecision  # noqa: E402
from sentinelagent.recovery_context import (  # noqa: E402
    RecoveryContextError,
    RecoveryContextIntegrityError,
    VerifiedRecoveryContextBuilder,
)
from sentinelagent.registry import AgentRegistry  # noqa: E402


@pytest.fixture
def context_runtime(tmp_path):
    registry = AgentRegistry(database_path=tmp_path / "registry.sqlite3")
    audit = PersistentAuditTrail(tmp_path / "audit.sqlite3")
    store = InteractionStore(
        tmp_path / "interactions.sqlite3",
        encryption_key=bytes(range(32)),
        key_id="recovery-context-test-key-v1",
    )
    seed_missing_agents(registry, ROOT / "config" / "local-agents.example.json")
    runtime = AuditedLocalSentinelRuntime(
        registry, audit, interaction_store=store
    )
    try:
        yield runtime, registry, audit, store, tmp_path
    finally:
        runtime.close()
        store.close()
        audit.close()
        registry.close()


def _replace_runtime(runtime, old_runtime_id="runtime-B-001"):
    decision = PolicyDecision(
        runtime_agent_id=old_runtime_id,
        risk_score=100,
        risk_level="HIGH",
        action=PolicyAction.QUARANTINE,
        reasons=["recovery context test"],
    )
    runtime.pipeline.policy_enforcer.enforce({old_runtime_id: decision})
    return runtime.pipeline.policy_enforcer.replacement_runtime_ids[old_runtime_id]


def test_manifest_contains_only_fully_authorized_redacted_context(context_runtime):
    runtime, registry, audit, store, _tmp = context_runtime
    interaction = runtime.submit_agent_interaction(
        "runtime-A-001",
        "runtime-B-001",
        {
            "message": "  inspect   this   task  ",
            "apiKey": "never-transfer-this-secret",
        },
        requested_permission="message:send",
        request_id="context-verified-001",
        trace_id="context-trace-001",
        edge_id="context-edge-001",
    )
    assert interaction.request_result.decision.value == "ALLOW"
    assert interaction.response_result is not None
    assert interaction.response_result.decision.value == "ALLOW"

    replacement_id = _replace_runtime(runtime)
    manifest = runtime.build_recovery_context_manifest(
        "runtime-B-001", replacement_id
    )

    assert manifest["evidence_status"] == "VERIFIED"
    assert manifest["restoration_mode"] == "REVIEW_ONLY_NOT_EXECUTED"
    assert manifest["automatic_replay"] is False
    assert manifest["context_count"] == 1
    context = manifest["contexts"][0]
    assert context["request_id"] == "context-verified-001"
    assert context["request_payload"]["message"] == "  inspect   this   task  "
    assert context["request_payload"]["apiKey"] == "[REDACTED]"
    assert context["response_payload"]["validation_status"] == "VALID"
    assert context["request_audit"]["event_hash"]
    assert context["response_audit"]["event_hash"]
    assert context["approval_evidence"] is None
    assert registry.get("runtime-B-001").status == AgentStatus.QUARANTINED
    assert registry.get(replacement_id).status == AgentStatus.ACTIVE
    assert store.get_interaction("context-verified-001")["request_transport_hash"] == context["request_transport_hash"]
    assert audit.verify_integrity()


def test_denied_or_incomplete_interaction_is_excluded(context_runtime):
    runtime, _registry, _audit, _store, _tmp = context_runtime
    denied = runtime.submit_agent_interaction(
        "runtime-A-001",
        "runtime-B-001",
        {"message": "do not restore"},
        requested_permission="admin:grant",
        request_id="context-denied-001",
        trace_id="context-denied-trace",
    )
    assert denied.request_result.decision.value == "DENY"

    replacement_id = _replace_runtime(runtime)
    manifest = runtime.build_recovery_context_manifest(
        "runtime-B-001", replacement_id
    )
    assert manifest["context_count"] == 0
    assert manifest["excluded_interaction_count"] == 1
    assert manifest["exclusion_reasons"]["missing_transport_hash_or_response"] == 1


def test_legacy_interaction_without_transport_hash_is_not_restored(context_runtime):
    runtime, _registry, _audit, store, _tmp = context_runtime
    store.store_request(
        request_id="context-legacy-001",
        trace_id="legacy-trace",
        edge_id="legacy-edge",
        source_runtime_id="runtime-A-001",
        target_runtime_id="runtime-B-001",
        request_payload={"message": "historical context"},
    )
    store.store_response("context-legacy-001", {"status": "VALID"})

    replacement_id = _replace_runtime(runtime)
    manifest = runtime.build_recovery_context_manifest(
        "runtime-B-001", replacement_id
    )
    assert manifest["context_count"] == 0
    assert manifest["exclusion_reasons"]["missing_transport_hash_or_response"] == 1


def test_approved_operation_requires_matching_allow_approval_audit(context_runtime):
    runtime, _registry, audit, _store, _tmp = context_runtime
    operation = {
        "operation_type": "update_record",
        "record_id": "r-7",
        "status": "ready",
        "message": "approved update request",
    }
    result = runtime.submit_agent_interaction(
        "runtime-A-001",
        "runtime-B-001",
        operation,
        requested_permission="message:send",
        action="EXECUTE_APPROVED_OPERATION",
        request_id="context-approved-001",
        trace_id="context-approved-trace",
        edge_id="context-approved-edge",
    )
    assert result.request_result.decision.value == "ALLOW"
    assert result.response_result is not None
    replacement_id = _replace_runtime(runtime)

    missing_approval = runtime.build_recovery_context_manifest(
        "runtime-B-001", replacement_id
    )
    assert missing_approval["context_count"] == 0
    assert missing_approval["exclusion_reasons"]["missing_or_ambiguous_approval_evidence"] == 1

    # Simulate the metadata-only event emitted by the approval verifier. Its
    # operation hash must equal the exact request transport hash in the edge log.
    interaction = runtime.interaction_store.get_interaction("context-approved-001")
    audit.record({
        "event_type": "APPROVAL_VERIFICATION",
        "approval_id": "approval-test-001",
        "issuer_runtime_id": "runtime-A-001",
        "subject_runtime_id": "runtime-B-001",
        "request_id": "context-approved-001",
        "trace_id": "context-approved-trace",
        "operation_hash": interaction["request_transport_hash"],
        "decision": "ALLOW",
        "decision_reason": "APPROVED",
    })
    verified = runtime.build_recovery_context_manifest(
        "runtime-B-001", replacement_id
    )
    assert verified["context_count"] == 1
    assert verified["contexts"][0]["approval_evidence"]["approval_id"] == "approval-test-001"


def test_audit_chain_tampering_fails_context_build_closed(context_runtime):
    runtime, _registry, audit, _store, _tmp = context_runtime
    runtime.submit_agent_interaction(
        "runtime-A-001",
        "runtime-B-001",
        {"message": "audit tampering check"},
        requested_permission="message:send",
        request_id="context-tamper-001",
        trace_id="context-tamper-trace",
    )
    replacement_id = _replace_runtime(runtime)
    with audit._lock:
        audit._connection.execute(
            "UPDATE audit_entries SET event_json = ? WHERE audit_id = 1",
            ('{"captured_at":"changed","event_type":"EDGE_AUTHORIZATION"}',),
        )

    with pytest.raises(ValueError, match="integrity"):
        runtime.build_recovery_context_manifest(
            "runtime-B-001", replacement_id
        )


def test_manifest_rejects_unrelated_or_invalid_replacement(context_runtime):
    runtime, _registry, _audit, _store, _tmp = context_runtime
    with pytest.raises(RecoveryContextError, match="QUARANTINED"):
        runtime.build_recovery_context_manifest(
            "runtime-B-001", "runtime-A-001"
        )


def test_interaction_transport_hash_tampering_is_detected(context_runtime):
    runtime, _registry, _audit, store, _tmp = context_runtime
    runtime.submit_agent_interaction(
        "runtime-A-001",
        "runtime-B-001",
        {"message": "transport hash integrity"},
        requested_permission="message:send",
        request_id="context-hash-tamper-001",
        trace_id="context-hash-tamper-trace",
    )
    replacement_id = _replace_runtime(runtime)
    with store._lock, store._connection:
        store._connection.execute(
            "UPDATE interaction_payloads SET request_transport_hash = ? WHERE request_id = ?",
            ("0" * 64, "context-hash-tamper-001"),
        )
    with pytest.raises(RecoveryContextIntegrityError, match="interaction integrity"):
        runtime.build_recovery_context_manifest(
            "runtime-B-001", replacement_id
        )
