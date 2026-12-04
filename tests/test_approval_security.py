from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sentinelagent.approval_security import (
    ApprovalSecurityEngine,
    create_signed_approval,
)
from sentinelagent.models import AgentRecord
from sentinelagent.registry import AgentRegistry


OPERATION = {
    "operation_type": "transfer_record",
    "record_id": "record-1042",
    "destination": "archive-A",
    "amount": 1,
}
ISSUED = datetime(2026, 12, 4, 10, 0, tzinfo=timezone.utc)
EXPIRES = ISSUED + timedelta(minutes=2)


def _public_bytes(private_key):
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


@pytest.fixture
def approval_system(tmp_path):
    registry = AgentRegistry()
    registry.register(AgentRecord(
        logical_agent_id="approver",
        runtime_agent_id="runtime-approver",
        role="approver",
        version="1.0",
        permissions={"approval:issue"},
        allowed_targets={"worker"},
    ))
    registry.register(AgentRecord(
        logical_agent_id="worker",
        runtime_agent_id="runtime-worker",
        role="worker",
        version="1.0",
        permissions={"record:execute"},
        allowed_targets={"approver"},
    ))
    registry.activate("runtime-approver")
    registry.activate("runtime-worker")

    private_key = Ed25519PrivateKey.generate()
    public_key = _public_bytes(private_key)
    clock_value = ISSUED + timedelta(seconds=30)
    engine = ApprovalSecurityEngine(
        registry,
        {"runtime-approver": public_key},
        {"runtime-approver": {"runtime-worker": {"transfer_record"}}},
        tmp_path / "approval-replay.sqlite3",
        clock=lambda: clock_value,
    )

    def signed(approval_id="approval-001", operation=OPERATION, **overrides):
        values = {
            "approval_id": approval_id,
            "issuer_runtime_id": "runtime-approver",
            "subject_runtime_id": "runtime-worker",
            "request_id": "request-001",
            "trace_id": "trace-001",
            "operation": operation,
            "issued_at": ISSUED.isoformat(),
            "expires_at": EXPIRES.isoformat(),
        }
        values.update(overrides)
        return create_signed_approval(private_key, **values)

    yield registry, engine, private_key, signed, tmp_path / "approval-replay.sqlite3"
    engine.close()
    registry.close()


def _verify(engine, approval, operation=OPERATION, **overrides):
    values = {
        "expected_operation": operation,
        "request_id": "request-001",
        "trace_id": "trace-001",
        "subject_runtime_id": "runtime-worker",
    }
    values.update(overrides)
    return engine.verify_and_consume(approval, **values)


def test_valid_approval_is_accepted_and_can_only_be_used_once(approval_system):
    _, engine, _, signed, _ = approval_system
    approval = signed()

    first = _verify(engine, approval)
    second = _verify(engine, approval)

    assert first.allowed is True
    assert first.reason == "APPROVED"
    assert first.operation_hash == approval.operation_hash
    assert second.allowed is False
    assert second.reason == "REPLAYED"


def test_exact_operation_mismatch_is_rejected_without_consuming_approval(approval_system):
    _, engine, _, signed, _ = approval_system
    approval = signed()
    changed = {**OPERATION, "destination": "different-archive"}

    rejected = _verify(engine, approval, operation=changed)
    accepted = _verify(engine, approval)

    assert rejected.allowed is False
    assert rejected.reason == "OPERATION_MISMATCH"
    assert accepted.allowed is True


def test_invalid_signature_is_rejected(approval_system):
    _, engine, _, signed, _ = approval_system
    approval = signed()
    tampered = replace(approval, signature="bm90LWEtdmFsaWQtc2lnbmF0dXJl")

    result = _verify(engine, tampered)

    assert result.allowed is False
    assert result.reason == "INVALID_SIGNATURE"


def test_malformed_approval_object_is_rejected(approval_system):
    _, engine, _, signed, _ = approval_system
    malformed = replace(signed(), operation_hash=None)

    result = _verify(engine, malformed)

    assert result.allowed is False
    assert result.reason == "INVALID_APPROVAL"


def test_request_trace_and_subject_are_bound_to_approval(approval_system):
    _, engine, _, signed, _ = approval_system
    approval = signed()

    assert _verify(engine, approval, request_id="other-request").reason == "REQUEST_MISMATCH"
    assert _verify(engine, approval, trace_id="other-trace").reason == "TRACE_MISMATCH"
    assert _verify(engine, approval, subject_runtime_id="other-worker").reason == "SUBJECT_MISMATCH"
    assert _verify(engine, approval).allowed is True


def test_issuer_without_approval_permission_is_rejected(approval_system, monkeypatch):
    registry, engine, _, signed, _ = approval_system
    original_get = registry.get

    def get_without_approval_permission(runtime_id):
        record = original_get(runtime_id)
        if runtime_id == "runtime-approver":
            record.permissions.clear()
        return record

    monkeypatch.setattr(registry, "get", get_without_approval_permission)
    result = _verify(engine, signed())

    assert result.allowed is False
    assert result.reason == "ISSUER_NOT_AUTHORIZED"


def test_operation_outside_issuer_subject_scope_is_rejected(approval_system):
    _, engine, private_key, signed, path = approval_system
    other_operation = {"operation_type": "delete_record", "record_id": "record-1042"}
    approval = signed(approval_id="approval-out-of-scope", operation=other_operation)

    result = _verify(engine, approval, operation=other_operation)

    assert result.allowed is False
    assert result.reason == "OPERATION_NOT_AUTHORIZED"


def test_expired_and_future_approvals_are_rejected(approval_system):
    _, engine, _, signed, _ = approval_system
    expired = signed(
        approval_id="approval-expired",
        expires_at=(ISSUED + timedelta(seconds=10)).isoformat(),
    )
    future_issued = signed(
        approval_id="approval-future",
        issued_at=(ISSUED + timedelta(hours=1)).isoformat(),
        expires_at=(ISSUED + timedelta(hours=1, minutes=1)).isoformat(),
    )

    assert _verify(engine, expired).reason == "EXPIRED"
    assert _verify(engine, future_issued).reason == "NOT_YET_VALID"


def test_approval_replay_protection_survives_engine_restart(approval_system):
    registry, engine, _, signed, database_path = approval_system
    approval = signed(approval_id="approval-persistent-replay")
    assert _verify(engine, approval).allowed is True
    engine.close()

    reopened = ApprovalSecurityEngine(
        registry,
        {"runtime-approver": approval_system[2].public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )},
        {"runtime-approver": {"runtime-worker": {"transfer_record"}}},
        database_path,
        clock=lambda: ISSUED + timedelta(seconds=30),
    )
    try:
        result = _verify(reopened, approval)
        assert result.allowed is False
        assert result.reason == "REPLAYED"
    finally:
        reopened.close()


def test_concurrent_attempts_consume_an_approval_only_once(approval_system):
    _, engine, _, signed, _ = approval_system
    approval = signed(approval_id="approval-concurrent")

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: _verify(engine, approval), range(8)))

    assert sum(result.allowed for result in results) == 1
    assert sum(result.reason == "REPLAYED" for result in results) == 7


def test_self_approval_is_rejected_by_default(approval_system):
    _, engine, private_key, _, _ = approval_system
    self_approval = create_signed_approval(
        private_key,
        approval_id="approval-self",
        issuer_runtime_id="runtime-approver",
        subject_runtime_id="runtime-approver",
        request_id="request-001",
        trace_id="trace-001",
        operation=OPERATION,
        issued_at=ISSUED.isoformat(),
        expires_at=EXPIRES.isoformat(),
    )

    result = _verify(engine, self_approval, subject_runtime_id="runtime-approver")

    assert result.allowed is False
    assert result.reason == "SELF_APPROVAL_NOT_ALLOWED"
