from __future__ import annotations

import json
import subprocess
from dataclasses import asdict
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sentinelagent.approval_security import ApprovalSecurityEngine, create_signed_approval
from sentinelagent.interaction_store import InteractionStore
from sentinelagent.models import AgentRecord, EdgeDecision
from sentinelagent.persistent_audit import PersistentAuditTrail
from sentinelagent.registry import AgentRegistry
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from run_audited_runtime import AuditedLocalSentinelRuntime  # noqa: E402


@pytest.fixture
def approved_runtime(tmp_path):
    registry = AgentRegistry(database_path=tmp_path / "registry.sqlite3")
    audit = PersistentAuditTrail(tmp_path / "audit.sqlite3")
    store = InteractionStore(
        tmp_path / "interactions.sqlite3",
        encryption_key=bytes(range(32)),
        key_id="approved-operation-test-key",
    )
    registry.register(AgentRecord(
        logical_agent_id="agent-A",
        runtime_agent_id="runtime-A-001",
        role="ingest",
        version="1.0",
        permissions={"approval:issue", "message:send"},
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

    now = datetime.now(timezone.utc)
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    engine = ApprovalSecurityEngine(
        registry,
        {"runtime-A-001": public_key},
        {"runtime-A-001": {"runtime-B-001": {"validate_message"}}},
        tmp_path / "approval-replay.sqlite3",
        clock=lambda: now,
    )
    runtime = AuditedLocalSentinelRuntime(
        registry,
        audit,
        interaction_store=store,
        approval_security_engine=engine,
    )

    def signed(operation, approval_id="approval-workflow-001", **overrides):
        values = {
            "approval_id": approval_id,
            "issuer_runtime_id": "runtime-A-001",
            "subject_runtime_id": "runtime-B-001",
            "request_id": "approved-request-001",
            "trace_id": "approved-trace-001",
            "operation": operation,
            "issued_at": (now - timedelta(seconds=5)).isoformat(),
            "expires_at": (now + timedelta(minutes=1)).isoformat(),
        }
        values.update(overrides)
        return create_signed_approval(private_key, **values)

    yield runtime, engine, store, audit, signed

    engine.close()
    store.close()
    audit.close()
    registry.close()


OPERATION = {
    "operation_type": "validate_message",
    "message": "review this approved message",
}


def test_signed_approval_is_verified_before_gateway_execution(approved_runtime):
    runtime, engine, store, audit, signed = approved_runtime
    approval = signed(OPERATION)

    result = runtime.run_approved_operation(
        approval,
        OPERATION,
        requested_permission="message:send",
        request_id="approved-request-001",
        trace_id="approved-trace-001",
    )

    assert result.approval_decision.allowed is True
    assert result.approval_decision.reason == "APPROVED"
    assert result.accepted is True
    assert result.interaction_result.request_result.decision == EdgeDecision.ALLOW
    assert result.interaction_result.response_result.decision == EdgeDecision.ALLOW
    assert result.interaction_result.response_payload["validation_status"] == "VALID"
    assert len(store.list_interactions(limit=10)) == 1

    records = audit.list_recent()
    approval_records = [row for row in records if row["event_type"] == "APPROVAL_VERIFICATION"]
    assert len(approval_records) == 1
    assert approval_records[0]["decision"] == "ALLOW"
    assert approval_records[0]["operation_hash"] == result.approval_decision.operation_hash
    assert "review this approved message" not in str(records)
    assert "signature" not in str(records).lower()
    assert runtime.pipeline.event_stream.size() == 3
    assert audit.verify_integrity()


def test_audited_cli_loads_approval_config_and_rejects_replay(tmp_path, monkeypatch):
    state_dir = tmp_path / "cli-state"
    agent_config = json.loads((ROOT / "config" / "local-agents.example.json").read_text())
    agent_config["agents"][0]["permissions"].append("approval:issue")
    agents_file = tmp_path / "agents.json"
    agents_file.write_text(json.dumps(agent_config))

    signer = Ed25519PrivateKey.generate()
    key_hex = signer.public_key().public_bytes_raw().hex()
    trust = tmp_path / "trust.json"
    trust.write_text(json.dumps({"issuers": {"runtime-A-001": {
        "public_key_hex": key_hex,
        "scopes": {"runtime-B-001": ["validate_message"]},
    }}}))
    now = datetime.now(timezone.utc)
    request_id = "cli-request"
    trace_id = "cli-trace"
    approval = create_signed_approval(
        signer,
        approval_id="cli-approval",
        issuer_runtime_id="runtime-A-001",
        subject_runtime_id="runtime-B-001",
        request_id=request_id,
        trace_id=trace_id,
        operation=OPERATION,
        issued_at=(now - timedelta(seconds=1)).isoformat(),
        expires_at=(now + timedelta(minutes=1)).isoformat(),
    )
    request = tmp_path / "operation.json"
    request.write_text(json.dumps({
        "approval": asdict(approval),
        "operation": OPERATION,
        "request_id": request_id,
        "trace_id": trace_id,
    }))
    monkeypatch.setenv("SENTINEL_INTERACTION_ENCRYPTION_KEY", bytes(range(32)).hex())
    command = [
        sys.executable, str(ROOT / "scripts" / "run_audited_runtime.py"),
        "--state-dir", str(state_dir), "--config", str(agents_file),
        "--approval-config", str(trust), "--approved-operation", str(request),
    ]
    first = subprocess.run(command, capture_output=True, text=True, timeout=10)
    assert first.returncode == 0, first.stderr
    assert json.loads(first.stdout)["accepted"]
    second = subprocess.run(command, capture_output=True, text=True, timeout=10)
    assert second.returncode == 1, second.stderr
    assert json.loads(second.stdout)["approval"]["reason"] == "REPLAYED"
    with PersistentAuditTrail(state_dir / "audit-trail.sqlite3") as audit:
        decisions = [
            row["decision"]
            for row in audit.list_recent()
            if row["event_type"] == "APPROVAL_VERIFICATION"
        ]
        assert decisions == ["DENY", "ALLOW"]
        assert audit.verify_integrity()


def test_operation_tampering_is_rejected_before_agent_execution(approved_runtime):
    runtime, engine, store, audit, signed = approved_runtime
    approval = signed(OPERATION)
    changed_operation = {**OPERATION, "message": "tampered message"}

    result = runtime.run_approved_operation(
        approval,
        changed_operation,
        requested_permission="message:send",
        request_id="approved-request-001",
        trace_id="approved-trace-001",
    )

    assert result.approval_decision.allowed is False
    assert result.approval_decision.reason == "OPERATION_MISMATCH"
    assert result.interaction_result is None
    assert store.list_interactions(limit=10) == []
    assert runtime.pipeline.event_stream.size() == 1
    approval_record = audit.list_recent()[0]
    assert approval_record["event_type"] == "APPROVAL_VERIFICATION"
    assert approval_record["decision"] == "DENY"
    assert approval_record["reason"] == "OPERATION_MISMATCH"


def test_replayed_approval_does_not_reach_gateway_twice(approved_runtime):
    runtime, engine, store, audit, signed = approved_runtime
    approval = signed(OPERATION)

    first = runtime.run_approved_operation(
        approval,
        OPERATION,
        requested_permission="message:send",
        request_id="approved-request-001",
        trace_id="approved-trace-001",
    )
    second = runtime.run_approved_operation(
        approval,
        OPERATION,
        requested_permission="message:send",
        request_id="approved-request-001",
        trace_id="approved-trace-001",
    )

    assert first.accepted is True
    assert second.approval_decision.allowed is False
    assert second.approval_decision.reason == "REPLAYED"
    assert second.interaction_result is None
    assert len(store.list_interactions(limit=10)) == 1
    assert runtime.pipeline.event_stream.size() == 4
    assert audit.verify_integrity()


def test_live_detection_reports_signed_scope_denials_without_disabling_issuer(approved_runtime):
    runtime, _, store, _, signed = approved_runtime
    runtime.pipeline.micro_batch_processor.batch_size = 2
    operation = {**OPERATION, "operation_type": "review_document"}
    for approval_id in ("out-of-scope-1", "out-of-scope-2"):
        result = runtime.run_approved_operation(
            signed(operation, approval_id=approval_id),
            operation,
            requested_permission="message:send",
            request_id="approved-request-001",
            trace_id="approved-trace-001",
        )
        assert result.approval_decision.reason == "OPERATION_NOT_AUTHORIZED"
        assert result.interaction_result is None

    result = runtime.pipeline.process_pending_events()
    alert = result["cross_batch_risk_assessments"]["runtime-A-001"]
    assert alert["risk_level"] == "MEDIUM"
    assert alert["reasons"] == ["REPEATED_APPROVAL_SECURITY_DENIALS"]
    assert result["policy_decisions_json"]["runtime-A-001"]["action"] == "MONITOR"
    assert not store.list_interactions()
    allowed = runtime.run_approved_operation(
        signed(OPERATION),
        OPERATION,
        requested_permission="message:send",
        request_id="approved-request-001",
        trace_id="approved-trace-001",
    )
    assert allowed.accepted


def test_valid_approval_does_not_bypass_gateway_permission_checks(approved_runtime):
    runtime, engine, store, audit, signed = approved_runtime
    approval = signed(OPERATION)

    result = runtime.run_approved_operation(
        approval,
        OPERATION,
        requested_permission="admin:execute",
        request_id="approved-request-001",
        trace_id="approved-trace-001",
    )

    assert result.approval_decision.allowed is True
    assert result.accepted is False
    assert result.interaction_result.request_result.decision == EdgeDecision.DENY
    assert result.interaction_result.response_result is None
    # The attempted, denied request is retained, but the target is not run.
    assert len(store.list_interactions(limit=10)) == 1
    records = audit.list_recent()
    approval_record = next(row for row in records if row["event_type"] == "APPROVAL_VERIFICATION")
    edge_record = next(row for row in records if row["event_type"] == "EDGE_AUTHORIZATION")
    assert approval_record["decision"] == "ALLOW"
    assert edge_record["decision"] == "DENY"
    assert audit.verify_integrity()
