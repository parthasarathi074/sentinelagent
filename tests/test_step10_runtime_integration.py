from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from run_live_runtime import seed_missing_agents  # noqa: E402
from run_audited_runtime import AuditedLocalSentinelRuntime  # noqa: E402
from sentinelagent.models import AgentStatus  # noqa: E402
from sentinelagent.persistent_audit import PersistentAuditTrail  # noqa: E402
from sentinelagent.policy import PolicyAction, PolicyDecision  # noqa: E402
from sentinelagent.recovery import PipelineRecoveryManager, RecoveryState  # noqa: E402
from sentinelagent.registry import AgentRegistry  # noqa: E402
from sentinelagent.interaction_store import InteractionStore  # noqa: E402


@pytest.fixture
def runtime_bundle(tmp_path):
    registry = AgentRegistry(database_path=tmp_path / "registry.sqlite3")
    audit = PersistentAuditTrail(tmp_path / "audit.sqlite3")
    store = InteractionStore(
        tmp_path / "interactions.sqlite3",
        encryption_key=bytes(range(32)),
        key_id="step10-test-key-v1",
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


def make_quarantine_decision(runtime_id: str) -> PolicyDecision:
    return PolicyDecision(
        runtime_agent_id=runtime_id,
        risk_score=100,
        risk_level="HIGH",
        action=PolicyAction.QUARANTINE,
        reasons=["step 10 replacement integration test"],
    )


def test_replacement_refreshes_handler_and_both_gateway_directions(runtime_bundle):
    runtime, registry, _audit, _store, _tmp_path = runtime_bundle
    old_runtime_id = "runtime-B-001"

    applied = runtime.pipeline.policy_enforcer.enforce(
        {old_runtime_id: make_quarantine_decision(old_runtime_id)}
    )
    replacement_id = runtime.pipeline.policy_enforcer.replacement_runtime_ids[
        old_runtime_id
    ]

    assert applied[old_runtime_id] == PolicyAction.QUARANTINE.value
    assert registry.get(old_runtime_id).status == AgentStatus.QUARANTINED
    assert registry.get(replacement_id).status == AgentStatus.ACTIVE
    assert old_runtime_id not in runtime.agent_executor.registered_runtime_ids
    assert replacement_id in runtime.agent_executor.registered_runtime_ids

    forward = runtime.submit_agent_interaction(
        "runtime-A-001",
        replacement_id,
        {"message": "  validate   after replacement  "},
        requested_permission="message:send",
        request_id="step10-forward-001",
    )
    assert forward.request_result.decision.value == "ALLOW"
    assert forward.response_result is not None
    assert forward.response_result.decision.value == "ALLOW"
    assert forward.response_payload["message"] == "validate after replacement"

    reverse = runtime.submit_agent_interaction(
        replacement_id,
        "runtime-A-001",
        {"message": "  ingest   after replacement  "},
        requested_permission="validation:execute",
        action="SUBMIT_MESSAGE",
        request_id="step10-reverse-001",
    )
    assert reverse.request_result.decision.value == "ALLOW"
    assert reverse.response_result is not None
    assert reverse.response_result.decision.value == "ALLOW"
    assert reverse.response_payload == {
        "status": "INGESTED",
        "message": "ingest after replacement",
    }

    with pytest.raises(ValueError, match="no trusted response permission"):
        runtime.submit_agent_interaction(
            "runtime-A-001",
            old_runtime_id,
            {"message": "must not use quarantined runtime"},
            requested_permission="message:send",
        )


def test_audited_runtime_persists_recovery_records_by_default(runtime_bundle):
    runtime, registry, audit, _store, tmp_path = runtime_bundle
    old_runtime_id = "runtime-B-001"
    decision = make_quarantine_decision(old_runtime_id)
    runtime.pipeline.policy_engine.evaluate_analysis = lambda _analysis: {
        old_runtime_id: decision
    }

    result = runtime.pipeline.process([{}], batch_id="step10-recovery-persist")
    recovery = result["recovery_results"][old_runtime_id]
    replacement_id = result["replacement_runtime_ids"][old_runtime_id]

    assert recovery["state"] == RecoveryState.RECOVERED.value
    assert recovery["replacement_runtime_id"] == replacement_id
    recovery_path = tmp_path / "recovery.sqlite3"
    assert recovery_path.is_file()

    restored_manager = PipelineRecoveryManager(
        registry, database_path=recovery_path
    )
    try:
        restored = restored_manager.get(old_runtime_id)
        assert restored is not None
        assert restored.state == RecoveryState.RECOVERED
        assert restored.replacement_runtime_id == replacement_id
    finally:
        restored_manager.close()

    assert audit.verify_integrity()

def test_replacement_retains_verified_context_as_read_only_metadata(runtime_bundle):
    runtime, _registry, _audit, _store, _tmp_path = runtime_bundle

    interaction = runtime.submit_agent_interaction(
        "runtime-A-001",
        "runtime-B-001",
        {"message": "historical task"},
        requested_permission="message:send",
        request_id="auto-context-integration-001",
    )
    assert interaction.request_result.decision.value == "ALLOW"
    assert interaction.response_result is not None
    assert interaction.response_result.decision.value == "ALLOW"

    old_runtime_id = "runtime-B-001"
    runtime.pipeline.policy_enforcer.enforce(
        {old_runtime_id: make_quarantine_decision(old_runtime_id)}
    )
    replacement_id = runtime.pipeline.policy_enforcer.replacement_runtime_ids[
        old_runtime_id
    ]

    manifest = runtime.recovery_context_manifests[replacement_id]

    assert manifest["evidence_status"] == "VERIFIED"
    assert manifest["restoration_mode"] == "REVIEW_ONLY_NOT_EXECUTED"
    assert manifest["automatic_replay"] is False
    assert manifest["context_count"] == 1
    assert (
        manifest["contexts"][0]["request_payload"]["message"]
        == "historical task"
    )

    # Mutating a returned copy must not modify the retained manifest.
    returned_copy = runtime.recovery_context_manifests
    returned_copy[replacement_id]["contexts"][0]["request_payload"][
        "message"
    ] = "tampered"

    retained = runtime.recovery_context_manifests[replacement_id]
    assert retained["contexts"][0]["request_payload"]["message"] == (
        "historical task"
    )


def test_replacement_does_not_retain_context_when_audit_verification_fails(
    runtime_bundle,
):
    runtime, registry, audit, _store, _tmp_path = runtime_bundle

    runtime.submit_agent_interaction(
        "runtime-A-001",
        "runtime-B-001",
        {"message": "audit verification failure"},
        requested_permission="message:send",
        request_id="auto-context-failure-001",
    )

    # Simulate audit-chain tampering before recovery context is built.
    with audit._lock:
        audit._connection.execute(
            "UPDATE audit_entries SET event_json = ? WHERE audit_id = 1",
            ('{"captured_at":"changed","event_type":"EDGE_AUTHORIZATION"}',),
        )

    old_runtime_id = "runtime-B-001"
    runtime.pipeline.policy_enforcer.enforce(
        {old_runtime_id: make_quarantine_decision(old_runtime_id)}
    )
    replacement_id = runtime.pipeline.policy_enforcer.replacement_runtime_ids[
        old_runtime_id
    ]

    # The replacement and handler refresh must still complete.
    assert registry.get(replacement_id).status == AgentStatus.ACTIVE
    assert replacement_id in runtime.agent_executor.registered_runtime_ids

    # Unverified historical context must not be exposed.
    assert replacement_id not in runtime.recovery_context_manifests
    assert runtime.recovery_context_failures[replacement_id] == "ValueError"
