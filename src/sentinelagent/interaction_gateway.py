"""Controlled request-response communication between local agents."""
from __future__ import annotations

import hashlib
import inspect
import json
from collections.abc import Callable, Mapping
from copy import deepcopy
from dataclasses import dataclass, replace
from threading import RLock
from types import MappingProxyType
from typing import Any
from uuid import uuid4

from .agent_runtime import AgentExecutor
from .edge import SentinelEdge, compute_sender_token
from .interaction_store import InteractionStore
from .models import EdgeDecision, EdgeRequest, EdgeResult, LogicalEdgeContext, utc_now


InteractionEventSink = Callable[[dict[str, Any]], None]


@dataclass(frozen=True)
class InteractionResult:
    """Result of a request-response exchange."""

    request_result: EdgeResult
    response_result: EdgeResult | None
    response_payload: dict[str, Any] | None
    request_snapshot_hash: str | None = None
    response_snapshot_hash: str | None = None
    edge_context: LogicalEdgeContext | None = None
    lineage: tuple[str, ...] = ()


class InteractionFailureRecordingError(RuntimeError):
    """Raised when an interaction failure cannot be recorded."""


class InteractionGateway:
    """Ensure both directions of an agent interaction pass through Sentinel."""

    def __init__(
        self,
        edge: SentinelEdge,
        executor: AgentExecutor,
        response_permissions: Mapping[tuple[str, str], str],
        interaction_event_sink: InteractionEventSink,
        interaction_store: InteractionStore | None = None,
    ) -> None:
        if not isinstance(response_permissions, Mapping):
            raise TypeError("response_permissions must be a mapping")

        if not response_permissions:
            raise ValueError("response_permissions must not be empty")

        if not callable(interaction_event_sink):
            raise TypeError("interaction_event_sink must be callable")

        if interaction_store is not None and not isinstance(
            interaction_store, InteractionStore
        ):
            raise TypeError("interaction_store must be an InteractionStore or None")

        trusted_permissions: dict[tuple[str, str], str] = {}

        for agent_pair, permission in response_permissions.items():
            if (
                not isinstance(agent_pair, tuple)
                or len(agent_pair) != 2
                or any(
                    not isinstance(agent_id, str) or not agent_id.strip()
                    for agent_id in agent_pair
                )
            ):
                raise ValueError(
                    "response permission keys must be pairs of non-empty runtime IDs"
                )

            if not isinstance(permission, str) or not permission.strip():
                raise ValueError(
                    "configured response permissions must be non-empty strings"
                )

            trusted_permissions[agent_pair] = permission

        self._edge = edge
        self._executor = executor
        self._interaction_event_sink = interaction_event_sink
        self._response_permissions_lock = RLock()
        self._response_permissions = MappingProxyType(trusted_permissions)
        self._interaction_store = interaction_store

    def replace_response_permissions(
        self, response_permissions: Mapping[tuple[str, str], str]
    ) -> None:
        """Atomically replace trusted runtime pairs after a runtime change."""
        if not isinstance(response_permissions, Mapping):
            raise TypeError("response_permissions must be a mapping")

        trusted_permissions: dict[tuple[str, str], str] = {}
        for agent_pair, permission in response_permissions.items():
            if (
                not isinstance(agent_pair, tuple)
                or len(agent_pair) != 2
                or any(
                    not isinstance(agent_id, str) or not agent_id.strip()
                    for agent_id in agent_pair
                )
            ):
                raise ValueError(
                    "response permission keys must be pairs of non-empty runtime IDs"
                )
            if not isinstance(permission, str) or not permission.strip():
                raise ValueError(
                    "configured response permissions must be non-empty strings"
                )
            trusted_permissions[agent_pair] = permission

        # An empty map is permitted during containment; it fails closed.
        with self._response_permissions_lock:
            self._response_permissions = MappingProxyType(trusted_permissions)

    @staticmethod
    def _payload_hash(payload: Mapping[str, Any]) -> str:
        """Hash the actual transport payload using canonical JSON."""
        encoded = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def _record_failure(
        self,
        request: EdgeRequest,
        payload_hash: str,
        error: Exception,
        event_type: str,
        failure_stage: str,
    ) -> None:
        """Record safe metadata for a failed interaction."""
        event = {
            "event_id": str(uuid4()),
            "event_type": event_type,
            "schema_version": "1.0",
            "timestamp": utc_now(),
            "request_id": request.request_id,
            "trace_id": request.trace_id,
            "edge_id": request.edge_id,
            "parent_event_id": request.request_id,
            "root_event_id": request.root_event_id or request.request_id,
            "attempt": request.attempt,
            "source_agent": {
                "runtime_id": request.source_runtime_id,
            },
            "target_agent": {
                "runtime_id": request.target_runtime_id,
            },
            "payload_hash": payload_hash,
            "failure_stage": failure_stage,
            "failure_type": type(error).__name__,
        }

        try:
            self._interaction_event_sink(event)
        except Exception as recording_error:
            raise InteractionFailureRecordingError(
                "interaction failure recording failed; "
                f"execution_error_type={type(error).__name__}; "
                f"recording_error_type={type(recording_error).__name__}"
            ) from recording_error

    def exchange(
        self,
        request: EdgeRequest,
        request_payload: Mapping[str, Any],
    ) -> InteractionResult:
        """Store, authorize, execute and validate an agent interaction."""
        if not isinstance(request, EdgeRequest):
            raise TypeError("request must be an EdgeRequest")

        if not isinstance(request_payload, Mapping):
            raise TypeError("request_payload must be a mapping")

        validation_error = SentinelEdge._validate_request(request)
        if validation_error is not None:
            raise ValueError(validation_error)

        pair = (request.source_runtime_id, request.target_runtime_id)
        with self._response_permissions_lock:
            response_permission = self._response_permissions.get(pair)

        if response_permission is None:
            raise ValueError(
                "no trusted response permission configured for this agent pair"
            )

        # One snapshot is used for hashing, persistence and execution.
        safe_payload = deepcopy(dict(request_payload))
        transport_hash = self._payload_hash(safe_payload)

        if request.payload_hash not in (None, transport_hash):
            raise ValueError("request payload hash does not match its contents")

        request_with_hash = replace(
            request,
            payload_hash=transport_hash,
        )

        request_snapshot_hash = None

        # Persist the attempted request before authorization. This retains
        # denied attempts as well as requests that proceed to execution.
        if self._interaction_store is not None:
            try:
                request_snapshot_hash = self._interaction_store.store_request(
                    request_id=request.request_id,
                    trace_id=request.trace_id,
                    edge_id=request.edge_id,
                    source_runtime_id=request.source_runtime_id,
                    target_runtime_id=request.target_runtime_id,
                    request_payload=safe_payload,
                    transport_hash=transport_hash,
                )
            except Exception as exc:
                self._record_failure(
                    request_with_hash,
                    transport_hash,
                    exc,
                    event_type="INTERACTION_STORAGE_FAILED",
                    failure_stage="REQUEST_STORAGE",
                )
                raise

        # First security checkpoint: sender -> receiver.
        request_result = self._edge.handle(request_with_hash)

        if request_result.decision != EdgeDecision.ALLOW:
            return InteractionResult(
                request_result=request_result,
                response_result=None,
                response_payload=None,
                request_snapshot_hash=request_snapshot_hash,
                edge_context=request_result.context,
                lineage=(str(request_result.event.get("event_id")),),
            )

        # Execute only after Sentinel allows the request.
        try:
            if hasattr(self._executor, "issue_execution_token") and hasattr(
                self._executor, "execute_authorized"
            ):
                token = self._executor.issue_execution_token(
                    request.target_runtime_id, purpose="gateway"
                )
                response = self._executor.execute_authorized(
                    request.target_runtime_id,
                    safe_payload,
                    execution_token=token,
                )
            else:
                response = self._executor.execute(
                    request.target_runtime_id,
                    safe_payload,
                )
        except TimeoutError as exc:
            self._record_failure(
                request_with_hash,
                transport_hash,
                exc,
                event_type="AGENT_EXECUTION_TIMEOUT",
                failure_stage="AGENT_EXECUTION",
            )
            raise
        except Exception as exc:
            self._record_failure(
                request_with_hash,
                transport_hash,
                exc,
                event_type="AGENT_EXECUTION_FAILED",
                failure_stage="AGENT_EXECUTION",
            )
            raise

        try:
            response_transport_hash = self._payload_hash(response)
        except Exception as exc:
            self._record_failure(
                request_with_hash,
                transport_hash,
                exc,
                event_type="AGENT_RESPONSE_SERIALIZATION_FAILED",
                failure_stage="RESPONSE_SERIALIZATION",
            )
            raise

        response_snapshot_hash = None

        # Store the actual response before checking reverse authorization.
        # A response that Sentinel blocks remains available for investigation.
        if self._interaction_store is not None:
            try:
                store_response = self._interaction_store.store_response
                try:
                    store_response_parameters = inspect.signature(
                        store_response
                    ).parameters
                except (TypeError, ValueError):
                    # If a callable cannot be inspected, require the new
                    # transport-hash-aware storage contract.
                    store_response_parameters = None

                accepts_transport_hash = (
                    store_response_parameters is None
                    or "transport_hash" in store_response_parameters
                    or any(
                        parameter.kind == inspect.Parameter.VAR_KEYWORD
                        for parameter in store_response_parameters.values()
                    )
                )
                if accepts_transport_hash:
                    response_snapshot_hash = store_response(
                        request.request_id,
                        response,
                        transport_hash=response_transport_hash,
                    )
                else:
                    # Preserve compatibility with legacy/custom storage
                    # adapters. Without a transport hash their record is
                    # deliberately ineligible for verified restoration.
                    response_snapshot_hash = store_response(
                        request.request_id, response
                    )
            except Exception as exc:
                self._record_failure(
                    request_with_hash,
                    transport_hash,
                    exc,
                    event_type="INTERACTION_STORAGE_FAILED",
                    failure_stage="RESPONSE_STORAGE",
                )
                raise

        # Second security checkpoint: receiver -> original sender.
        root_event_id = request.root_event_id or request.request_id
        response_request = EdgeRequest(
            request_id=f"{request.request_id}:response",
            trace_id=request.trace_id,
            edge_id=request.edge_id,
            source_runtime_id=request.target_runtime_id,
            target_runtime_id=request.source_runtime_id,
            action="RETURN_RESPONSE",
            requested_permission=response_permission,
            resource_id=request.resource_id,
            payload_hash=response_transport_hash,
            protocol_version=request.protocol_version,
            parent_event_id=request.request_id,
            root_event_id=root_event_id,
            attempt=request.attempt,
        )
        edge_secret = getattr(self._edge, "_sender_auth_secret", None)
        if edge_secret is not None:
            response_request.sender_token = compute_sender_token(
                response_request, edge_secret
            )

        response_result = self._edge.handle(response_request)
        lineage = (
            str(request_result.event.get("event_id")),
            str(response_result.event.get("event_id")),
        )

        if response_result.decision != EdgeDecision.ALLOW:
            denied_context = (
                replace(
                    request_result.context,
                    communication_outcome="RESPONSE_DENIED",
                )
                if request_result.context is not None
                else None
            )
            return InteractionResult(
                request_result=request_result,
                response_result=response_result,
                response_payload=None,
                request_snapshot_hash=request_snapshot_hash,
                response_snapshot_hash=response_snapshot_hash,
                edge_context=denied_context,
                lineage=lineage,
            )

        completed_context = (
            replace(
                request_result.context,
                communication_outcome="COMPLETED",
            )
            if request_result.context is not None
            else None
        )
        return InteractionResult(
            request_result=request_result,
            response_result=response_result,
            response_payload=deepcopy(response),
            request_snapshot_hash=request_snapshot_hash,
            response_snapshot_hash=response_snapshot_hash,
            edge_context=completed_context,
            lineage=lineage,
        )
