"""Use the real verifier for the synthetic approval-scope evaluation."""

from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sentinelagent.approval_security import ApprovalSecurityEngine, create_signed_approval
from sentinelagent.models import EdgeRequest
from sentinelagent.registry import AgentRegistry


class ApprovalScopeFixture:
    def __init__(self, registry: AgentRegistry) -> None:
        agents = registry.all_agents()
        self._keys = {
            agent.runtime_agent_id: Ed25519PrivateKey.generate() for agent in agents
        }
        self._clock = datetime(2026, 1, 1, tzinfo=timezone.utc)
        scopes = {
            issuer.runtime_agent_id: {
                subject.runtime_agent_id: ["validate_message"]
                for subject in agents if subject.logical_agent_id in issuer.allowed_targets
            }
            for issuer in agents
        }
        self._engine = ApprovalSecurityEngine(
            registry,
            {runtime_id: key.public_key() for runtime_id, key in self._keys.items()},
            scopes,
            ":memory:",
            clock=lambda: self._clock,
        )

    def observe(self, request: EdgeRequest) -> dict[str, Any]:
        operation = {"operation_type": request.action, "resource_id": request.resource_id}
        approval_id = f"approval:{request.request_id}"
        approval = create_signed_approval(
            self._keys[request.source_runtime_id],
            approval_id=approval_id,
            issuer_runtime_id=request.source_runtime_id,
            subject_runtime_id=request.target_runtime_id,
            request_id=request.request_id,
            trace_id=request.trace_id,
            operation=operation,
            issued_at=(self._clock - timedelta(seconds=1)).isoformat(),
            expires_at=(self._clock + timedelta(seconds=1)).isoformat(),
        )
        result = self._engine.verify_and_consume(
            approval, expected_operation=operation, request_id=request.request_id,
            trace_id=request.trace_id, subject_runtime_id=request.target_runtime_id,
        )
        return {
            "event_id": approval_id,
            "event_type": "APPROVAL_VERIFICATION",
            "schema_version": "1.0",
            "timestamp": request.timestamp,
            "issuer_runtime_id": request.source_runtime_id,
            "subject_runtime_id": request.target_runtime_id,
            "request_id": request.request_id,
            "trace_id": request.trace_id,
            "operation_hash": result.operation_hash,
            "decision": "ALLOW" if result.allowed else "DENY",
            "decision_reason": result.reason,
        }

    def close(self) -> None:
        self._engine.close()
