from __future__ import annotations

import hashlib
import hmac
import json
import logging
import sqlite3
from copy import deepcopy
from datetime import datetime
from pathlib import Path
from threading import RLock
from typing import Any, Callable
from uuid import uuid4

from .models import EdgeDecision, EdgeRequest, EdgeResult, LogicalEdgeContext
from .registry import AgentRegistry


logger = logging.getLogger(__name__)


def compute_sender_token(request: EdgeRequest, secret: bytes) -> str:
    """Compute a canonical HMAC-SHA256 proof binding sender identity to request fields."""
    if not isinstance(secret, (bytes, bytearray)) or len(secret) < 16:
        raise ValueError("secret must be bytes with length >= 16")
    canonical = json.dumps(
        {
            "request_id": request.request_id,
            "trace_id": request.trace_id,
            "edge_id": request.edge_id,
            "source_runtime_id": request.source_runtime_id,
            "target_runtime_id": request.target_runtime_id,
            "action": request.action,
            "requested_permission": request.requested_permission,
            "payload_hash": request.payload_hash,
            "timestamp": request.timestamp,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hmac.new(bytes(secret), canonical, hashlib.sha256).hexdigest()


class SentinelEdge:
    """
    Inline security checkpoint for one logical source-target relationship.

    The edge performs fast-path security checks, validates sender/target
    identities, prevents replay attacks, maintains LogicalEdgeContext and
    event lineage, and publishes structured security events.
    """

    _REQUIRED_STRING_FIELDS = (
        "request_id",
        "trace_id",
        "edge_id",
        "source_runtime_id",
        "target_runtime_id",
        "action",
        "requested_permission",
        "timestamp",
        "protocol_version",
    )

    _OPTIONAL_STRING_FIELDS = (
        "resource_id",
        "payload_hash",
        "source_logical_id",
        "target_logical_id",
        "parent_event_id",
        "root_event_id",
        "sender_token",
    )

    def __init__(
        self,
        registry: AgentRegistry,
        event_sink: Callable[[dict[str, Any]], None] | None = None,
        *,
        enable_replay_protection: bool = True,
        replay_database_path: str | Path | None = None,
        sender_auth_secret: bytes | None = None,
    ) -> None:
        if sender_auth_secret is not None and (
            not isinstance(sender_auth_secret, (bytes, bytearray))
            or len(sender_auth_secret) < 16
        ):
            raise ValueError("sender_auth_secret must be bytes with length >= 16")
        self.registry = registry
        self.event_sink = event_sink
        self._enable_replay_protection = bool(enable_replay_protection)
        self._sender_auth_secret = (
            bytes(sender_auth_secret) if sender_auth_secret is not None else None
        )
        self._lock = RLock()
        self._seen_request_ids: set[str] = set()
        self._contexts_by_request_id: dict[str, LogicalEdgeContext] = {}
        self._lineage_by_root: dict[str, list[dict[str, Any]]] = {}
        self._replay_conn: sqlite3.Connection | None = None

        if replay_database_path is not None:
            path = str(replay_database_path)
            if path != ":memory:":
                Path(path).parent.mkdir(parents=True, exist_ok=True)
            self._replay_conn = sqlite3.connect(path, check_same_thread=False)
            with self._replay_conn:
                self._replay_conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS edge_seen_requests (
                        request_id TEXT PRIMARY KEY,
                        edge_id TEXT NOT NULL,
                        seen_at TEXT NOT NULL
                    )
                    """
                )
            rows = self._replay_conn.execute(
                "SELECT request_id FROM edge_seen_requests"
            ).fetchall()
            self._seen_request_ids.update(row[0] for row in rows)

    def close(self) -> None:
        with self._lock:
            if self._replay_conn is not None:
                self._replay_conn.close()
                self._replay_conn = None

    def get_edge_context(self, request_id: str) -> LogicalEdgeContext | None:
        """Return the recorded LogicalEdgeContext for ``request_id``, if any."""
        with self._lock:
            return self._contexts_by_request_id.get(request_id)

    def get_lineage(self, root_event_id: str) -> list[dict[str, Any]]:
        """Return ordered lineage event summaries sharing ``root_event_id``."""
        with self._lock:
            return deepcopy(self._lineage_by_root.get(root_event_id, []))

    def _record_context(
        self,
        context: LogicalEdgeContext,
        event: dict[str, Any],
    ) -> None:
        root_id = context.root_event_id or event["event_id"]
        with self._lock:
            self._contexts_by_request_id[context.request_id] = context
            self._lineage_by_root.setdefault(root_id, []).append(
                {
                    "event_id": event["event_id"],
                    "parent_event_id": event.get("parent_event_id"),
                    "root_event_id": root_id,
                    "request_id": context.request_id,
                    "trace_id": context.trace_id,
                    "edge_id": context.edge_id,
                    "decision": context.policy_decision.value,
                    "communication_outcome": context.communication_outcome,
                    "timestamp": context.timestamp,
                }
            )

    def _check_and_mark_replay(self, request: EdgeRequest) -> bool:
        """Return True if ``request.request_id`` was already processed."""
        if not self._enable_replay_protection:
            return False
        with self._lock:
            if request.request_id in self._seen_request_ids:
                return True
            if self._replay_conn is not None:
                try:
                    with self._replay_conn:
                        self._replay_conn.execute(
                            "INSERT INTO edge_seen_requests VALUES (?, ?, ?)",
                            (request.request_id, request.edge_id, request.timestamp),
                        )
                except sqlite3.IntegrityError:
                    self._seen_request_ids.add(request.request_id)
                    return True
            self._seen_request_ids.add(request.request_id)
            return False

    def handle(self, request: EdgeRequest) -> EdgeResult:
        validation_error = self._validate_request(request)

        if validation_error is not None:
            result = self._deny_invalid_request(request, validation_error)
            self._publish(result.event)
            return result

        if self._check_and_mark_replay(request):
            result = self._deny_replay(request)
            self._publish(result.event)
            return result

        try:
            source = self.registry.get(request.source_runtime_id)
            target = self.registry.get(request.target_runtime_id)
        except KeyError as exc:
            result = self._deny(
                request=request,
                reason=str(exc),
                source=None,
                target=None,
            )
            self._publish(result.event)
            return result

        if (
            request.source_logical_id is not None
            and request.source_logical_id != source.logical_agent_id
        ):
            result = self._deny(
                request=request,
                reason=(
                    "Sender identity spoofing detected: "
                    f"expected {source.logical_agent_id}, got {request.source_logical_id}"
                ),
                source=source,
                target=target,
            )
            self._publish(result.event)
            return result

        if (
            request.target_logical_id is not None
            and request.target_logical_id != target.logical_agent_id
        ):
            result = self._deny(
                request=request,
                reason=(
                    "Target identity mismatch: "
                    f"expected {target.logical_agent_id}, got {request.target_logical_id}"
                ),
                source=source,
                target=target,
            )
            self._publish(result.event)
            return result

        if self._sender_auth_secret is not None:
            expected_token = compute_sender_token(request, self._sender_auth_secret)
            supplied_token = request.sender_token or ""
            if not hmac.compare_digest(supplied_token, expected_token):
                result = self._deny(
                    request=request,
                    reason="Invalid or missing sender authentication token",
                    source=source,
                    target=target,
                )
                self._publish(result.event)
                return result

        # Preserve the registry's authorization decision and explanation.
        authorized, reason = self.registry.is_authorized(
            source_runtime_id=request.source_runtime_id,
            target_runtime_id=request.target_runtime_id,
            requested_permission=request.requested_permission,
        )

        if not authorized:
            result = self._deny(
                request=request,
                reason=reason,
                source=source,
                target=target,
            )
        else:
            result = self._allow(
                request=request,
                source=source,
                target=target,
            )

        self._publish(result.event)
        return result

    @classmethod
    def _validate_request(cls, request: Any) -> str | None:
        if not isinstance(request, EdgeRequest):
            return "Invalid request: expected an EdgeRequest"

        for field in cls._REQUIRED_STRING_FIELDS:
            value = getattr(request, field, None)
            if not isinstance(value, str) or not value.strip():
                return (
                    f"Invalid request: {field} "
                    "must be a non-empty string"
                )

        try:
            datetime.fromisoformat(request.timestamp.replace("Z", "+00:00"))
        except ValueError:
            return "Invalid request: timestamp must be a valid ISO-8601 timestamp"

        attempt = getattr(request, "attempt", 1)
        if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 1:
            return "Invalid request: attempt must be a positive integer"

        for field in cls._OPTIONAL_STRING_FIELDS:
            value = getattr(request, field, None)
            if value is not None and not isinstance(value, str):
                return (
                    f"Invalid request: {field} "
                    "must be a string or None"
                )

        return None

    def _deny_replay(self, request: EdgeRequest) -> EdgeResult:
        reason = f"Replay detected: duplicate request_id '{request.request_id}'"
        root_event_id = request.root_event_id or request.request_id
        context = LogicalEdgeContext(
            edge_id=request.edge_id,
            request_id=request.request_id,
            trace_id=request.trace_id,
            source_logical_id=request.source_logical_id,
            source_runtime_id=request.source_runtime_id,
            target_logical_id=request.target_logical_id,
            target_runtime_id=request.target_runtime_id,
            operation=request.action,
            requested_permission=request.requested_permission,
            resource_id=request.resource_id,
            authorized=False,
            authorization_reason=reason,
            policy_decision=EdgeDecision.DENY,
            timestamp=request.timestamp,
            communication_outcome="REPLAY_REJECTED",
            parent_event_id=request.parent_event_id or request.request_id,
            root_event_id=root_event_id,
            attempt=request.attempt,
        )
        event = {
            "event_id": f"{request.request_id}:replay:{uuid4().hex[:8]}",
            "event_type": "POLICY_VIOLATION",
            "schema_version": request.protocol_version,
            "timestamp": request.timestamp,
            "edge_id": request.edge_id,
            "request_id": request.request_id,
            "trace_id": request.trace_id,
            "parent_event_id": context.parent_event_id,
            "root_event_id": root_event_id,
            "attempt": request.attempt,
            "source_agent": {
                "logical_id": request.source_logical_id,
                "runtime_id": request.source_runtime_id,
                "status": None,
            },
            "target_agent": {
                "logical_id": request.target_logical_id,
                "runtime_id": request.target_runtime_id,
                "status": None,
            },
            "action": request.action,
            "requested_permission": request.requested_permission,
            "resource_id": request.resource_id,
            "payload_hash": request.payload_hash,
            "authorization": {
                "requested_permission": request.requested_permission,
                "allowed": False,
                "policy_id": "sentinel-edge-replay-guard",
                "decision_reason": reason,
            },
            "decision": EdgeDecision.DENY.value,
            "decision_reason": reason,
            "logical_edge_context": context.to_dict(),
        }
        self._record_context(context, event)
        return EdgeResult(
            decision=EdgeDecision.DENY,
            reason=reason,
            event=event,
            context=context,
        )

    def _deny_invalid_request(
        self,
        request: Any,
        reason: str,
    ) -> EdgeResult:
        def safe_value(field: str) -> str | None:
            value = getattr(request, field, None)
            return value if isinstance(value, str) else None

        req_id = safe_value("request_id") or "invalid-request"
        trace_id = safe_value("trace_id") or ""
        edge_id = safe_value("edge_id") or ""
        root_event_id = safe_value("root_event_id") or req_id
        context = LogicalEdgeContext(
            edge_id=edge_id,
            request_id=req_id,
            trace_id=trace_id,
            source_logical_id=safe_value("source_logical_id"),
            source_runtime_id=safe_value("source_runtime_id"),
            target_logical_id=safe_value("target_logical_id"),
            target_runtime_id=safe_value("target_runtime_id"),
            operation=safe_value("action"),
            requested_permission=safe_value("requested_permission"),
            resource_id=safe_value("resource_id"),
            authorized=False,
            authorization_reason=reason,
            policy_decision=EdgeDecision.DENY,
            timestamp=safe_value("timestamp"),
            communication_outcome="INVALID_REQUEST",
            parent_event_id=safe_value("parent_event_id"),
            root_event_id=root_event_id,
            attempt=1,
        )

        event = {
            "event_id": req_id,
            "event_type": "INTER_AGENT_REQUEST",
            "schema_version": safe_value("protocol_version") or "1.0",
            "timestamp": safe_value("timestamp"),
            "edge_id": safe_value("edge_id"),
            "request_id": safe_value("request_id"),
            "trace_id": safe_value("trace_id"),
            "parent_event_id": safe_value("parent_event_id"),
            "root_event_id": root_event_id,
            "attempt": 1,
            "source_agent": {
                "logical_id": None,
                "runtime_id": safe_value("source_runtime_id"),
                "status": None,
            },
            "target_agent": {
                "logical_id": None,
                "runtime_id": safe_value("target_runtime_id"),
                "status": None,
            },
            "action": safe_value("action"),
            "requested_permission": safe_value("requested_permission"),
            "resource_id": safe_value("resource_id"),
            "payload_hash": safe_value("payload_hash"),
            "authorization": {
                "requested_permission": safe_value("requested_permission"),
                "allowed": False,
                "policy_id": "sentinel-edge-schema",
                "decision_reason": reason,
            },
            "decision": EdgeDecision.DENY.value,
            "decision_reason": reason,
            "logical_edge_context": context.to_dict(),
        }

        return EdgeResult(
            decision=EdgeDecision.DENY,
            reason=reason,
            event=event,
            context=context,
        )

    def _allow(
        self,
        request: EdgeRequest,
        source: Any,
        target: Any,
    ) -> EdgeResult:
        event, context = self._event(
            request=request,
            source=source,
            target=target,
            decision=EdgeDecision.ALLOW,
            reason="authorized",
            outcome="AUTHORIZED",
        )
        self._record_context(context, event)

        return EdgeResult(
            decision=EdgeDecision.ALLOW,
            reason="authorized",
            event=event,
            context=context,
        )

    def _deny(
        self,
        request: EdgeRequest,
        reason: str,
        source: Any,
        target: Any,
    ) -> EdgeResult:
        event, context = self._event(
            request=request,
            source=source,
            target=target,
            decision=EdgeDecision.DENY,
            reason=reason,
            outcome="DENIED",
        )
        self._record_context(context, event)

        return EdgeResult(
            decision=EdgeDecision.DENY,
            reason=reason,
            event=event,
            context=context,
        )

    @staticmethod
    def _event(
        request: EdgeRequest,
        source: Any,
        target: Any,
        decision: EdgeDecision,
        reason: str,
        outcome: str,
    ) -> tuple[dict[str, Any], LogicalEdgeContext]:
        source_logical = source.logical_agent_id if source else request.source_logical_id
        target_logical = target.logical_agent_id if target else request.target_logical_id
        root_event_id = request.root_event_id or request.request_id
        allowed = decision == EdgeDecision.ALLOW
        context = LogicalEdgeContext(
            edge_id=request.edge_id,
            request_id=request.request_id,
            trace_id=request.trace_id,
            source_logical_id=source_logical,
            source_runtime_id=request.source_runtime_id,
            target_logical_id=target_logical,
            target_runtime_id=request.target_runtime_id,
            operation=request.action,
            requested_permission=request.requested_permission,
            resource_id=request.resource_id,
            authorized=allowed,
            authorization_reason=reason,
            policy_decision=decision,
            timestamp=request.timestamp,
            communication_outcome=outcome,
            parent_event_id=request.parent_event_id,
            root_event_id=root_event_id,
            attempt=request.attempt,
        )
        event = {
            "event_id": request.request_id,
            "event_type": "INTER_AGENT_REQUEST",
            "schema_version": request.protocol_version,
            "timestamp": request.timestamp,
            "edge_id": request.edge_id,
            "request_id": request.request_id,
            "trace_id": request.trace_id,
            "parent_event_id": request.parent_event_id,
            "root_event_id": root_event_id,
            "attempt": request.attempt,
            "source_agent": {
                "logical_id": source_logical,
                "runtime_id": request.source_runtime_id,
                "status": source.status.value if source else None,
            },
            "target_agent": {
                "logical_id": target_logical,
                "runtime_id": request.target_runtime_id,
                "status": target.status.value if target else None,
            },
            "action": request.action,
            "requested_permission": request.requested_permission,
            "resource_id": request.resource_id,
            "payload_hash": request.payload_hash,
            "authorization": {
                "requested_permission": request.requested_permission,
                "allowed": allowed,
                "policy_id": "sentinel-edge-registry",
                "decision_reason": reason,
            },
            "decision": decision.value,
            "decision_reason": reason,
            "logical_edge_context": context.to_dict(),
        }
        return event, context

    def _publish(self, event: dict[str, Any]) -> None:
        source_agent = event.get("source_agent")
        target_agent = event.get("target_agent")
        source_runtime_id = (
            source_agent.get("runtime_id")
            if isinstance(source_agent, dict)
            else None
        )
        target_runtime_id = (
            target_agent.get("runtime_id")
            if isinstance(target_agent, dict)
            else None
        )

        logger.info(
            (
                "sentinel_edge_decision request_id=%r trace_id=%r edge_id=%r "
                "source_runtime_id=%r target_runtime_id=%r decision=%r "
                "reason=%r"
            ),
            event.get("request_id"),
            event.get("trace_id"),
            event.get("edge_id"),
            source_runtime_id,
            target_runtime_id,
            event.get("decision"),
            event.get("decision_reason"),
        )

        if self.event_sink is not None:
            try:
                self.event_sink(event)
            except Exception as exc:
                logger.error(
                    (
                        "sentinel_edge_event_publish_failed request_id=%r "
                        "trace_id=%r edge_id=%r error_type=%s"
                    ),
                    event.get("request_id"),
                    event.get("trace_id"),
                    event.get("edge_id"),
                    type(exc).__name__,
                )
                raise
