"""Local development runtime that connects edge requests to the live dashboard.

This module composes existing SentinelAgent objects; it does not modify the
pipeline, registry, or dashboard implementation. Bind to loopback unless a
separate authenticated deployment layer is provided.
"""
from __future__ import annotations

import base64
import hmac
import json
import logging
import ssl
from pathlib import Path
from collections.abc import Mapping
from http.server import HTTPServer
from typing import Any, Callable
from urllib.parse import urlparse
from uuid import uuid4

from sentinelagent.agent_runtime import AgentExecutor
from sentinelagent.analysis_pipeline import AnalysisPipeline
from sentinelagent.approval_security import Approval, ApprovalSecurityEngine
from sentinelagent.interaction_gateway import InteractionGateway, InteractionResult
from sentinelagent.interaction_store import InteractionStore
from sentinelagent.lifecycle_authority import (
    LifecycleUnavailable,
    RemoteLifecycleAuthority,
    validate_service_token,
)
from sentinelagent.orchestrator import (
    ApprovedOperationResult,
    LocalAgentOrchestrator,
    MessageWorkflowResult,
)
from sentinelagent.dashboard import make_handler
from sentinelagent.data_lineage import data_operation_evidence
from sentinelagent.live_dashboard import LiveDashboardSnapshotProvider
from sentinelagent.models import AgentStatus, EdgeDecision, EdgeRequest, EdgeResult
from sentinelagent.persistent_event_stream import PersistentEventStream
from sentinelagent.policy import PolicyEngine
from sentinelagent.registry import AgentRegistry
from sentinelagent.runtime_credentials import RuntimeCredentialAuthority
from sentinelagent.temporary_agents import (
    TEMPORARY_AGENT_HANDLERS,
    TEMPORARY_AGENT_RESPONSE_PERMISSIONS,
)

logger = logging.getLogger(__name__)
MAX_REQUEST_BYTES = 64 * 1024
EDGE_REQUEST_FIELDS = {
    "request_id",
    "trace_id",
    "edge_id",
    "source_runtime_id",
    "target_runtime_id",
    "action",
    "requested_permission",
    "resource_id",
    "payload_hash",
    "timestamp",
    "protocol_version",
}


class LocalSentinelRuntime:
    """Own the shared pipeline/registry instances used by API and dashboard."""

    def __init__(
        self,
        registry: AgentRegistry,
        *,
        batch_size: int = 10,
        max_wait_seconds: float = 1.0,
        event_stream: Any | None = None,
        interaction_store: InteractionStore | None = None,
        approval_security_engine: ApprovalSecurityEngine | None = None,
        recovery_database_path: str | Path | None = None,
        policy_engine: PolicyEngine | None = None,
    ) -> None:
        if batch_size <= 0:
            raise ValueError("batch_size must be greater than zero")
        if max_wait_seconds <= 0:
            raise ValueError("max_wait_seconds must be greater than zero")
        self.registry = registry
        # The stream is intentionally the existing in-memory EventStream in
        # this local runner. Use a durable broker/stream adapter for production.
        self.pipeline = AnalysisPipeline(
            registry=registry,
            event_stream=event_stream,
            batch_size=batch_size,
            max_wait_seconds=max_wait_seconds,
            recovery_database_path=recovery_database_path,
            require_security_evidence=True,
            policy_engine=policy_engine,
        )
        self.dashboard_provider = LiveDashboardSnapshotProvider(
            self.pipeline,
            self.registry,
        )
        self.interaction_store = interaction_store
        self.approval_security_engine = approval_security_engine
        self.agent_executor: AgentExecutor | None = None
        self.interaction_gateway: InteractionGateway | None = None
        if interaction_store is not None:
            self._configure_agent_interactions()
        if (
            self.agent_executor is not None
            and self.pipeline.policy_enforcer is not None
        ):
            self.pipeline.policy_enforcer.on_replacement = (
                self._on_runtime_replacement
            )
        self.agent_orchestrator: LocalAgentOrchestrator | None = None
        if self.agent_executor is not None:
            self.agent_orchestrator = LocalAgentOrchestrator(
                registry=self.registry,
                executor=self.agent_executor,
                interaction_submitter=self.submit_agent_interaction,
                approval_security_engine=self.approval_security_engine,
                approval_event_sink=(
                    self.pipeline.event_stream.publish
                    if self.approval_security_engine is not None
                    else None
                ),
            )

    def _configure_agent_interactions(self) -> None:
        """Wire supported temporary handlers into the shared Sentinel pipeline."""
        edge = self.pipeline.sentinel_edge
        if edge is None:
            raise RuntimeError("An AgentRegistry is required for agent interactions")

        self.agent_executor = AgentExecutor(self.registry)
        self._refresh_agent_interactions(initial=True)

    def _refresh_agent_interactions(self, *, initial: bool = False) -> None:
        """Synchronize handlers and trusted pairs with active registry runtimes."""
        if self.agent_executor is None:
            return

        agents = self.registry.all_agents()
        executor = self.agent_executor

        # Remove handlers belonging to quarantined or otherwise inactive runtimes.
        for runtime_id in executor.registered_runtime_ids:
            try:
                runtime_record = self.registry.get(runtime_id)
            except KeyError:
                executor.unregister_handler(runtime_id)
                continue
            if runtime_record.status != AgentStatus.ACTIVE:
                executor.unregister_handler(runtime_id)

        handler_runtime_ids: set[str] = set()
        for agent in agents:
            if agent.status != AgentStatus.ACTIVE:
                continue
            handler = TEMPORARY_AGENT_HANDLERS.get(agent.role)
            if handler is None:
                continue
            if agent.runtime_agent_id not in executor.registered_runtime_ids:
                executor.register_handler(agent.runtime_agent_id, handler)
            handler_runtime_ids.add(agent.runtime_agent_id)

        response_permissions: dict[tuple[str, str], str] = {}
        for source in agents:
            if source.runtime_agent_id not in handler_runtime_ids:
                continue
            for target in agents:
                if target.runtime_agent_id not in handler_runtime_ids:
                    continue
                if source.runtime_agent_id == target.runtime_agent_id:
                    continue
                if target.logical_agent_id not in source.allowed_targets:
                    continue

                response_permission = TEMPORARY_AGENT_RESPONSE_PERMISSIONS.get(
                    target.role
                )
                if (
                    response_permission is None
                    or response_permission not in target.permissions
                ):
                    continue

                response_permissions[
                    (source.runtime_agent_id, target.runtime_agent_id)
                ] = response_permission

        if self.interaction_gateway is None:
            if not response_permissions:
                raise ValueError(
                    "No supported temporary-agent interaction pairs were found in the registry"
                )
            edge = self.pipeline.sentinel_edge
            if edge is None:
                raise RuntimeError("An AgentRegistry is required for agent interactions")
            self.interaction_gateway = InteractionGateway(
                edge=edge,
                executor=executor,
                response_permissions=response_permissions,
                interaction_event_sink=self.pipeline.event_stream.publish,
                interaction_store=self.interaction_store,
            )
        else:
            # An empty map fails closed if containment leaves no valid pairs.
            self.interaction_gateway.replace_response_permissions(response_permissions)

    def _on_runtime_replacement(
        self, old_runtime_id: str, replacement_runtime_id: str
    ) -> None:
        """Refresh execution and gateway identity after registry replacement."""
        if self.agent_executor is None or self.interaction_gateway is None:
            return
        replacement = self.registry.get(replacement_runtime_id)
        if replacement.status != AgentStatus.ACTIVE:
            raise RuntimeError("Replacement runtime is not ACTIVE")
        self._refresh_agent_interactions()

    def close(self) -> None:
        """Close resources owned by the runtime (not injected stores)."""
        if self.pipeline.recovery_manager is not None:
            self.pipeline.recovery_manager.close()

    def submit_agent_interaction(
        self,
        source_runtime_id: str,
        target_runtime_id: str,
        payload: Mapping[str, Any],
        *,
        requested_permission: str,
        action: str = "SEND_MESSAGE",
        request_id: str | None = None,
        trace_id: str | None = None,
        edge_id: str | None = None,
        resource_id: str | None = None,
    ) -> InteractionResult:
        """
        Submit an interaction from a trusted in-process orchestrator.

        This is deliberately not exposed as an unauthenticated HTTP route.
        The caller must obtain source identity from its trusted execution context.
        """
        if self.interaction_gateway is None:
            raise RuntimeError(
                "Agent interactions are disabled; configure an encrypted InteractionStore"
            )

        source = self.registry.get(source_runtime_id)
        target = self.registry.get(target_runtime_id)
        request = EdgeRequest(
            request_id=request_id or str(uuid4()),
            trace_id=trace_id or str(uuid4()),
            edge_id=edge_id or f"edge-{source.logical_agent_id}-{target.logical_agent_id}",
            source_runtime_id=source_runtime_id,
            target_runtime_id=target_runtime_id,
            action=action,
            requested_permission=requested_permission,
            resource_id=resource_id,
        )
        return self.interaction_gateway.exchange(request, payload)

    def run_message_workflow(
        self,
        message: Any,
        *,
        request_id: str | None = None,
        trace_id: str | None = None,
        edge_id: str | None = None,
        resource_id: str | None = None,
    ) -> MessageWorkflowResult:
        """Run the local ingest -> validator workflow through the gateway."""
        if self.agent_orchestrator is None:
            raise RuntimeError(
                "Agent workflows are disabled; configure an encrypted InteractionStore"
            )
        return self.agent_orchestrator.run_message_workflow(
            message,
            request_id=request_id,
            trace_id=trace_id,
            edge_id=edge_id,
            resource_id=resource_id,
        )

    def run_approved_operation(
        self,
        approval: Approval,
        operation: Mapping[str, Any],
        *,
        requested_permission: str,
        request_id: str,
        trace_id: str,
        edge_id: str | None = None,
        resource_id: str | None = None,
    ) -> ApprovedOperationResult:
        """Execute an operation only after a signed approval is verified."""
        if self.agent_orchestrator is None:
            raise RuntimeError(
                "Approved operations are disabled; configure an encrypted InteractionStore"
            )
        return self.agent_orchestrator.run_approved_operation(
            approval,
            operation,
            requested_permission=requested_permission,
            request_id=request_id,
            trace_id=trace_id,
            edge_id=edge_id,
            resource_id=resource_id,
        )

    def submit_edge_request(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Validate and route a JSON payload through the real SentinelEdge."""
        unknown_fields = set(payload) - EDGE_REQUEST_FIELDS
        if unknown_fields:
            raise ValueError(
                "Unsupported field(s): " + ", ".join(sorted(unknown_fields))
            )
        try:
            request = EdgeRequest(**payload)
        except TypeError as exc:
            raise ValueError(f"Invalid EdgeRequest fields: {exc}") from exc

        result = self.pipeline.handle_edge_request(request)
        return {
            "accepted": True,
            "request_id": request.request_id,
            "edge_id": request.edge_id,
            "decision": result.decision.value,
            "reason": result.reason,
            "event_queued": True,
        }

    def process_pending_events(self) -> dict[str, Any] | None:
        """Process at most one ready batch using the configured batch window."""
        return self.pipeline.process_pending_events()

    def record_data_operation(
        self,
        authorization: EdgeResult,
        *,
        version_hash: str,
        parent_hash: str | None = None,
    ) -> None:
        """Record a completed read/write from a trusted in-process data adapter."""
        if not isinstance(authorization, EdgeResult) or authorization.decision != EdgeDecision.ALLOW:
            raise PermissionError("Data operation requires an allowed Edge request")
        edge = authorization.event
        kind = {"data:read": "DATA_READ", "data:write": "DATA_WRITE"}.get(
            edge.get("requested_permission")
        )
        evidence = data_operation_evidence({
            "event_type": kind,
            "event_id": f'data:{edge["request_id"]}',
            "request_id": edge["request_id"],
            "trace_id": edge["trace_id"],
            "source_runtime_id": edge["source_agent"]["runtime_id"],
            "resource_id": edge["resource_id"],
            "version_hash": version_hash,
            "parent_hash": parent_hash,
        })
        event = {
            **evidence,
            "schema_version": "1.0",
            "edge_id": edge["edge_id"],
            "timestamp": edge["timestamp"],
        }
        stream = self.pipeline.event_stream
        if isinstance(stream, PersistentEventStream):
            stream.publish(event, receipt=("local_data_operation", evidence["event_id"]))
        else:
            stream.publish(event)


class _RuntimeHTTPServer(HTTPServer):
    """Single-threaded server so SQLite registry access stays thread-local."""

    def __init__(
        self, address, handler, runtime: LocalSentinelRuntime, tls_context=None, poll_telemetry=None
    ):
        self.runtime = runtime
        self._tls_context = tls_context
        self._poll_telemetry = poll_telemetry
        super().__init__(address, handler)

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(5)
        if self._tls_context is not None:
            try:
                connection = self._tls_context.wrap_socket(connection, server_side=True)
            except OSError:
                connection.close()
                raise
        return connection, address

    def service_actions(self) -> None:
        # Called by serve_forever on the same thread as registry/API access.
        # It honors the pipeline's batch size and time-window conditions.
        if self._poll_telemetry is not None:
            self._poll_telemetry()
        try:
            self.runtime.process_pending_events()
        except Exception as exc:  # pipeline records the failure and restores the batch
            logger.error(
                "sentinel_runtime_batch_error error_type=%s",
                type(exc).__name__,
            )

def create_runtime_server(
    runtime: LocalSentinelRuntime,
    host: str = "127.0.0.1",
    port: int = 8765,
    rejection_callback: Callable[[int, str], None] | None = None,
    *,
    tls_context: ssl.SSLContext | None = None,
    viewer_password: str | None = None,
    operator_password: str | None = None,
    credential_authority: RuntimeCredentialAuthority | None = None,
    remote_lifecycle: RemoteLifecycleAuthority | None = None,
    lifecycle_service_token: str | None = None,
    poll_telemetry: Callable[[], None] | None = None,
) -> HTTPServer:
    """Create the dashboard plus POST /api/edge-requests local endpoint."""
    if not (0 <= port <= 65535):
        raise ValueError("port must be between 0 and 65535")
    passwords = (viewer_password, operator_password)
    if any(password is not None for password in passwords):
        if (
            tls_context is None
            or any(not password or len(password) < 16 for password in passwords)
            or viewer_password == operator_password
        ):
            raise ValueError("Dashboard authentication requires TLS and distinct role passwords")
    elif host not in {"127.0.0.1", "::1", "localhost"}:
        raise ValueError("A network dashboard requires authentication and TLS")
    if (credential_authority is not None or remote_lifecycle is not None) and tls_context is None:
        raise ValueError("Runtime credentials require TLS")
    if remote_lifecycle is not None and credential_authority is not None:
        raise ValueError("Configure either a local or a remote credential authority")
    if credential_authority is None and remote_lifecycle is None and host not in {
        "127.0.0.1", "::1", "localhost"
    }:
        raise ValueError("A network runtime requires agent credential verification")
    lifecycle_header = None
    if lifecycle_service_token is not None:
        if credential_authority is None or tls_context is None:
            raise ValueError("The lifecycle endpoint requires a local credential authority and TLS")
        lifecycle_header = ("Bearer " + validate_service_token(lifecycle_service_token)).encode()
    if poll_telemetry is not None and lifecycle_header is None:
        raise ValueError("Only the authoritative lifecycle server can poll coordinator telemetry")
    if remote_lifecycle is not None:
        runtime.pipeline.sentinel_edge.lifecycle_policy = remote_lifecycle.admit_edge

    def basic_header(username: str, password: str) -> bytes:
        return b"Basic " + base64.b64encode(f"{username}:{password}".encode())

    viewer_header = basic_header("viewer", viewer_password) if viewer_password else None
    operator_header = basic_header("operator", operator_password) if operator_password else None

    allowed_rejections = {
        (400, "invalid_content_length"),
        (400, "invalid_request_body_size"),
        (400, "invalid_edge_request"),
        (404, "not_found"),
        (403, "agent_credential_rejected"),
        (413, "invalid_request_body_size"),
        (415, "content_type_must_be_application_json"),
    }

    def record_rejection(status: int, error_code: str) -> None:
        if rejection_callback is None:
            return

        if (status, error_code) not in allowed_rejections:
            logger.warning("sentinel_runtime_rejection_audit_invalid_code")
            return

        try:
            rejection_callback(status, error_code)
        except Exception as exc:
            logger.error(
                "sentinel_runtime_rejection_audit_error error_type=%s",
                type(exc).__name__,
            )

    BaseHandler = make_handler(runtime.dashboard_provider)

    class RuntimeHandler(BaseHandler):
        def _lifecycle_admission(self) -> None:
            if lifecycle_header is None:
                self._send(404, {"error": "not_found"})
                return
            provided = self.headers.get("Authorization", "").encode()
            if not hmac.compare_digest(provided, lifecycle_header):
                self._send(401, {"error": "authentication_required"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 1 <= length <= 4096:
                    raise ValueError("Invalid content length")
                payload = json.loads(self.rfile.read(length))
                fields = {"source_runtime_id", "target_runtime_id", "requested_permission"}
                if (
                    not isinstance(payload, dict) or not fields <= payload.keys()
                    or payload.keys() - fields - {"credential"}
                    or any(not isinstance(payload[name], str) or not 1 <= len(payload[name]) <= 256
                           for name in fields)
                ):
                    raise ValueError("Invalid admission fields")
            except (TypeError, ValueError, OSError):
                self._send(400, {"error": "invalid_admission_request"})
                return
            try:
                allowed, _ = runtime.registry.is_authorized(
                    payload["source_runtime_id"], payload["target_runtime_id"],
                    payload["requested_permission"],
                )
            except KeyError:
                allowed = False
            if allowed and "credential" in payload:
                allowed = credential_authority.verify(payload["source_runtime_id"], payload["credential"])
            self._send(200, {"allowed": allowed})

        def _authorize(self, *, write: bool = False) -> bool:
            if viewer_header is None:
                return True
            provided = self.headers.get("Authorization", "").encode()
            if hmac.compare_digest(provided, operator_header):
                return True
            if hmac.compare_digest(provided, viewer_header):
                if write:
                    self._send(403, {"error": "operator_access_required"})
                    return False
                return True
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="SentinelAgent"')
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return False

        def do_GET(self) -> None:  # noqa: N802 - stdlib handler contract
            if self._authorize():
                super().do_GET()

        def do_POST(self) -> None:  # noqa: N802 - stdlib handler contract
            path = urlparse(self.path).path
            if path == "/api/lifecycle/admit":
                self._lifecycle_admission()
                return
            if not self._authorize(write=True):
                return

            if path != "/api/edge-requests":
                raw_length = self.headers.get("Content-Length", "0")
                try:
                    body_length = int(raw_length)
                except ValueError:
                    body_length = 0

                if 0 < body_length <= MAX_REQUEST_BYTES:
                    self.rfile.read(body_length)

                record_rejection(404, "not_found")
                self._send(404, {"error": "not_found"})
                return

            content_type = self.headers.get("Content-Type", "")
            if content_type.split(";", 1)[0].strip().lower() != "application/json":
                record_rejection(
                    415,
                    "content_type_must_be_application_json",
                )
                self._send(
                    415,
                    {"error": "content_type_must_be_application_json"},
                )
                return

            raw_length = self.headers.get("Content-Length")
            try:
                length = int(raw_length or "0")
            except ValueError:
                record_rejection(400, "invalid_content_length")
                self._send(400, {"error": "invalid_content_length"})
                return

            if length <= 0 or length > MAX_REQUEST_BYTES:
                status = 413 if length > MAX_REQUEST_BYTES else 400
                record_rejection(status, "invalid_request_body_size")
                self._send(status, {"error": "invalid_request_body_size"})
                return

            try:
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                if not isinstance(payload, dict):
                    raise ValueError("JSON body must be an object")
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
                record_rejection(400, "invalid_edge_request")
                self._send(
                    400,
                    {"error": "invalid_edge_request", "detail": str(exc)},
                )
                return

            try:
                if remote_lifecycle is not None and not remote_lifecycle.allows(
                    payload, credential=self.headers.get("X-Sentinel-Agent-Token", "")
                ):
                    record_rejection(403, "agent_credential_rejected")
                    self._send(403, {"error": "agent_or_lifecycle_rejected"})
                    return
                if credential_authority is not None and not credential_authority.verify(
                    payload.get("source_runtime_id"), self.headers.get("X-Sentinel-Agent-Token", "")
                ):
                    record_rejection(403, "agent_credential_rejected")
                    self._send(403, {"error": "agent_credential_rejected"})
                    return
                response = runtime.submit_edge_request(payload)
            except LifecycleUnavailable:
                self._send(503, {"error": "lifecycle_authority_unavailable"})
                return
            except ValueError:
                # Validation failures are client errors; do not expose details
                # that could contain untrusted input.
                record_rejection(400, "invalid_edge_request")
                self._send(400, {"error": "invalid_edge_request"})
                return
            except Exception as exc:
                logger.error(
                    "sentinel_runtime_request_error error_type=%s",
                    type(exc).__name__,
                )
                self._send(500, {"error": "edge_request_unavailable"})
                return

            self._send(202, response)

        def log_message(self, fmt: str, *args) -> None:
            # Never echo request bodies, which could contain sensitive metadata.
            return

    return _RuntimeHTTPServer((host, port), RuntimeHandler, runtime, tls_context, poll_telemetry)
