from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


def utc_now() -> str:
    """Return a timezone-aware UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


class AgentStatus(str, Enum):
    REGISTERED = "REGISTERED"
    ACTIVE = "ACTIVE"
    SUSPICIOUS = "SUSPICIOUS"
    QUARANTINED = "QUARANTINED"


class EdgeDecision(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    RESTRICT = "RESTRICT"
    THROTTLE = "THROTTLE"


@dataclass
class AgentRecord:
    logical_agent_id: str
    runtime_agent_id: str
    role: str
    version: str
    permissions: set[str]
    allowed_targets: set[str]

    status: AgentStatus = AgentStatus.REGISTERED

    credentials_reference: str | None = None

    created_at: str = field(default_factory=utc_now)
    activated_at: str | None = None
    quarantined_at: str | None = None

    replacement_for: str | None = None
    replaced_by: str | None = None


@dataclass
class EdgeRequest:
    request_id: str
    trace_id: str
    edge_id: str

    source_runtime_id: str
    target_runtime_id: str

    action: str
    requested_permission: str

    resource_id: str | None = None
    payload_hash: str | None = None

    timestamp: str = field(default_factory=utc_now)
    protocol_version: str = "1.0"
    source_logical_id: str | None = None
    target_logical_id: str | None = None
    parent_event_id: str | None = None
    root_event_id: str | None = None
    attempt: int = 1
    sender_token: str | None = None


@dataclass(frozen=True)
class LogicalEdgeContext:
    """Authoritative logical relationship and security state for an edge exchange."""

    edge_id: str
    request_id: str
    trace_id: str
    source_logical_id: str | None
    source_runtime_id: str | None
    target_logical_id: str | None
    target_runtime_id: str | None
    operation: str | None
    requested_permission: str | None
    resource_id: str | None
    authorized: bool
    authorization_reason: str
    policy_decision: EdgeDecision
    timestamp: str | None
    communication_outcome: str
    parent_event_id: str | None = None
    root_event_id: str | None = None
    attempt: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "edge_id": self.edge_id,
            "request_id": self.request_id,
            "trace_id": self.trace_id,
            "source_logical_id": self.source_logical_id,
            "source_runtime_id": self.source_runtime_id,
            "target_logical_id": self.target_logical_id,
            "target_runtime_id": self.target_runtime_id,
            "operation": self.operation,
            "requested_permission": self.requested_permission,
            "resource_id": self.resource_id,
            "authorized": self.authorized,
            "authorization_reason": self.authorization_reason,
            "policy_decision": self.policy_decision.value,
            "timestamp": self.timestamp,
            "communication_outcome": self.communication_outcome,
            "parent_event_id": self.parent_event_id,
            "root_event_id": self.root_event_id,
            "attempt": self.attempt,
        }


@dataclass
class EdgeResult:
    decision: EdgeDecision
    reason: str
    event: dict[str, Any]
    context: LogicalEdgeContext | None = None