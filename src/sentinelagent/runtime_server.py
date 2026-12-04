"""Local development runtime that connects edge requests to the live dashboard.

This module composes existing SentinelAgent objects; it does not modify the
pipeline, registry, or dashboard implementation. Bind to loopback unless a
separate authenticated deployment layer is provided.
"""
from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from collections.abc import Mapping
from http.server import HTTPServer
from typing import Any, Callable
from urllib.parse import urlparse
from uuid import uuid4

from sentinelagent.agent_runtime import AgentExecutor
from sentinelagent.analysis_pipeline import AnalysisPipeline
from sentinelagent.approval_security import Approval, ApprovalSecurityEngine
from sentinelagent.detection_engine import DetectionConfig
from sentinelagent.distributed_workers import SharedCoordinationStore
from sentinelagent.falkordb_graph import FalkorDBInteractionGraph
from sentinelagent.interaction_gateway import InteractionGateway, InteractionResult
from sentinelagent.interaction_store import InteractionStore
from sentinelagent.kafka_adapter import KafkaDisconnectedError, KafkaEventConsumer, KafkaEventPublisher
from sentinelagent.langgraph_orchestrator import LangGraphAgentOrchestrator
from sentinelagent.orchestrator import (
    ApprovedOperationResult,
    LocalAgentOrchestrator,
    MessageWorkflowResult,
)
from sentinelagent.dashboard import make_handler
from sentinelagent.live_dashboard import LiveDashboardSnapshotProvider
from sentinelagent.models import AgentStatus, EdgeRequest
from sentinelagent.persistent_event_stream import PersistentEventStream
from sentinelagent.registry import AgentRegistry
from sentinelagent.risk_engine import RiskConfig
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
    "source_logical_id",
    "target_logical_id",
    "parent_event_id",
    "root_event_id",
    "attempt",
    "sender_token",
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
        edge_replay_database_path: str | Path | None = None,
        edge_sender_auth_secret: bytes | None = None,
        orchestrator_backend: str | None = None,
        orchestration_event_sink: Callable[[dict[str, Any]], None] | None = None,
        orchestrator_checkpoint_db: str | Path | None = None,
        orchestrator_max_retries: int = 0,
        falkordb_graph: FalkorDBInteractionGraph | None = None,
        detection_config: DetectionConfig | None = None,
        risk_config: RiskConfig | None = None,
        policy_engine: Any | None = None,
        coordination_store: SharedCoordinationStore | None = None,
        dispatch_to_workers: bool = False,
        coordinator_id: str | None = None,
        worker_heartbeat_ttl_seconds: float = 30.0,
        kafka_publisher: KafkaEventPublisher | None = None,
        kafka_consumer: KafkaEventConsumer | None = None,
        kafka_status_provider: Callable[[], dict[str, Any]] | None = None,
        audit_provider: Callable[[], list[dict[str, Any]]] | None = None,
    ) -> None:
        if batch_size <= 0:
            raise ValueError("batch_size must be greater than zero")
        if max_wait_seconds <= 0:
            raise ValueError("max_wait_seconds must be greater than zero")
        selected_backend = (
            orchestrator_backend
            if orchestrator_backend is not None
            else os.getenv("SENTINEL_ORCHESTRATOR_BACKEND", "langgraph")
        ).strip().lower()
        if selected_backend not in {"langgraph", "local"}:
            raise ValueError("orchestrator_backend must be 'langgraph' or 'local'")
        self.orchestrator_backend = selected_backend
        self.registry = registry
        self.coordination_store = coordination_store
        self.dispatch_to_workers = bool(dispatch_to_workers)
        self._coordinator_id = coordinator_id or f"coordinator-{os.getpid()}"
        self._worker_heartbeat_ttl_seconds = float(worker_heartbeat_ttl_seconds)
        self.kafka_publisher = kafka_publisher
        self.kafka_consumer = kafka_consumer
        self._kafka_status: dict[str, Any] = {
            "configured": bool(kafka_publisher is not None or kafka_consumer is not None),
            "topic": getattr(kafka_publisher, "topic", None) or getattr(kafka_consumer, "topic", None),
            "published": 0,
            "consumed": 0,
            "publish_errors": 0,
            "consume_errors": 0,
            "last_error": None,
        }
        self._custom_kafka_status_provider = kafka_status_provider

        self.pipeline = AnalysisPipeline(
            registry=registry,
            event_stream=event_stream,
            batch_size=batch_size,
            max_wait_seconds=max_wait_seconds,
            recovery_database_path=recovery_database_path,
            edge_replay_database_path=edge_replay_database_path,
            edge_sender_auth_secret=edge_sender_auth_secret,
            falkordb_graph=falkordb_graph,
            detection_config=detection_config,
            risk_config=risk_config,
            policy_engine=policy_engine,
        )
        self._install_event_dispatch_hooks()
        self.dashboard_provider = LiveDashboardSnapshotProvider(
            self.pipeline,
            self.registry,
            audit_provider=audit_provider,
            coordination_store=self.coordination_store,
            kafka_status_provider=self.kafka_status_snapshot,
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
        self.agent_orchestrator: LocalAgentOrchestrator | LangGraphAgentOrchestrator | None = None
        if self.agent_executor is not None:
            approval_sink = (
                self.pipeline.event_stream.publish
                if self.approval_security_engine is not None
                else None
            )
            if selected_backend == "langgraph":
                self.agent_orchestrator = LangGraphAgentOrchestrator(
                    registry=self.registry,
                    executor=self.agent_executor,
                    interaction_submitter=self.submit_agent_interaction,
                    approval_security_engine=self.approval_security_engine,
                    approval_event_sink=approval_sink,
                    orchestration_event_sink=orchestration_event_sink,
                    checkpoint_database_path=orchestrator_checkpoint_db,
                    max_retries=orchestrator_max_retries,
                )
            else:
                self.agent_orchestrator = LocalAgentOrchestrator(
                    registry=self.registry,
                    executor=self.agent_executor,
                    interaction_submitter=self.submit_agent_interaction,
                    approval_security_engine=self.approval_security_engine,
                    approval_event_sink=approval_sink,
                )

    def _configure_agent_interactions(self) -> None:
        """Wire supported temporary handlers into the shared Sentinel pipeline."""
        edge = self.pipeline.sentinel_edge
        if edge is None:
            raise RuntimeError("An AgentRegistry is required for agent interactions")

        self.agent_executor = AgentExecutor(
            self.registry,
            require_gateway_authorization=True,
        )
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

    def kafka_status_snapshot(self) -> dict[str, Any]:
        """Return live Kafka transport status and counters."""
        if self._custom_kafka_status_provider is not None:
            return dict(self._custom_kafka_status_provider())
        return dict(self._kafka_status)

    def _install_event_dispatch_hooks(self) -> None:
        """Forward locally published security events to Kafka and worker coordination store."""
        if self.kafka_publisher is None and not (
            self.coordination_store is not None and self.dispatch_to_workers
        ):
            return
        stream = self.pipeline.event_stream
        original_publish = stream.publish
        self._raw_stream_publish = original_publish

        def hooked_publish(event: dict[str, Any], *args: Any, **kwargs: Any) -> Any:
            sequence = original_publish(event, *args, **kwargs)
            self._forward_local_event(event)
            return sequence

        stream.publish = hooked_publish
        if self.pipeline.sentinel_edge is not None:
            self.pipeline.sentinel_edge.event_sink = hooked_publish

    def _forward_local_event(self, event: Any) -> None:
        if not isinstance(event, dict):
            return
        if self.kafka_publisher is not None:
            edge_id = event.get("edge_id") or "default-edge"
            try:
                self.kafka_publisher.publish(event, edge_id=str(edge_id))
                self._kafka_status["published"] += 1
                self._kafka_status["last_error"] = None
            except Exception as exc:
                self._kafka_status["publish_errors"] += 1
                self._kafka_status["last_error"] = f"{type(exc).__name__}: {exc}"
                logger.warning("kafka_publish_forward_failed error=%s", type(exc).__name__)
        if self.coordination_store is not None and self.dispatch_to_workers:
            self.coordination_store.enqueue_event(event)

    def close(self) -> None:
        """Close resources owned by the runtime (not injected stores)."""
        if isinstance(self.agent_orchestrator, LangGraphAgentOrchestrator):
            self.agent_orchestrator.close()
        if self.pipeline.sentinel_edge is not None:
            self.pipeline.sentinel_edge.close()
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
        parent_event_id: str | None = None,
        root_event_id: str | None = None,
        attempt: int = 1,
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
        resolved_request_id = request_id or str(uuid4())
        request = EdgeRequest(
            request_id=resolved_request_id,
            trace_id=trace_id or str(uuid4()),
            edge_id=edge_id or f"edge-{source.logical_agent_id}-{target.logical_agent_id}",
            source_runtime_id=source_runtime_id,
            target_runtime_id=target_runtime_id,
            action=action,
            requested_permission=requested_permission,
            resource_id=resource_id,
            source_logical_id=source.logical_agent_id,
            target_logical_id=target.logical_agent_id,
            parent_event_id=parent_event_id,
            root_event_id=root_event_id or resolved_request_id,
            attempt=attempt,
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
        if self.coordination_store is not None:
            coordinated = self.poll_distributed_coordination()
            if coordinated is not None:
                return coordinated
            if self.dispatch_to_workers:
                return None
        return self.pipeline.process_pending_events()

    def poll_distributed_coordination(self) -> dict[str, Any] | None:
        """Maintain worker/lease health and apply completed worker batches to coordinator."""
        store = self.coordination_store
        if store is None:
            return None
        store.reclaim_expired_leases()
        if self._worker_heartbeat_ttl_seconds > 0:
            store.mark_stale_workers_unhealthy(self._worker_heartbeat_ttl_seconds)
        token = store.acquire_coordinator_lease(self._coordinator_id)
        if token is None:
            return None

        last_result: dict[str, Any] | None = None
        for pending in store.list_pending_coordinator_results():
            result = self.pipeline.apply_worker_analysis_result(
                pending["analysis_result"],
                batch_id=pending["batch_id"],
            )
            store.mark_batch_coordinator_applied(pending["batch_id"])
            last_result = result
        return last_result

    def poll_kafka_intake(self, *, max_messages: int = 16) -> int:
        """Consume available Kafka events into the durable stream / worker queue."""
        if self.kafka_consumer is None:
            return 0
        raw_stream = self.pipeline.event_stream
        raw_publish = getattr(self, "_raw_stream_publish", raw_stream.publish)
        staged_events: list[dict[str, Any]] = []

        class _CapturingStream:
            def publish(self, event: dict[str, Any], *, receipt: Any = None) -> Any:
                if isinstance(raw_stream, PersistentEventStream):
                    res = raw_publish(event, receipt=receipt)
                else:
                    res = raw_publish(event)
                staged_events.append(event)
                return res

        try:
            staged = self.kafka_consumer.stage_batch(
                _CapturingStream(),  # type: ignore[arg-type]
                max_events=max_messages,
                timeout=0.01,
            )
        except KafkaDisconnectedError as exc:
            self._kafka_status["consume_errors"] += 1
            self._kafka_status["last_error"] = f"{type(exc).__name__}: {exc}"
            logger.warning("kafka_intake_transient_error error=%s", exc)
            return 0

        if staged:
            self._kafka_status["consumed"] += staged
            self._kafka_status["last_error"] = None
            if self.coordination_store is not None and self.dispatch_to_workers:
                for ev in staged_events:
                    self.coordination_store.enqueue_event(ev)
        return staged

    def poll_background_integrations(self) -> dict[str, Any] | None:
        """Run one non-blocking tick of Kafka intake, worker coordination, and analysis."""
        self.poll_kafka_intake()
        coordinated = self.poll_distributed_coordination()
        if coordinated is not None:
            return coordinated
        if self.dispatch_to_workers and self.coordination_store is not None:
            return None
        return self.pipeline.process_pending_events()


class _RuntimeHTTPServer(HTTPServer):
    """Single-threaded server so SQLite registry access stays thread-local."""

    def __init__(self, address, handler, runtime: LocalSentinelRuntime):
        self.runtime = runtime
        super().__init__(address, handler)

    def service_actions(self) -> None:
        # Called by serve_forever on the same thread as registry/API access.
        # It honors the pipeline's batch size and time-window conditions.
        try:
            self.runtime.poll_background_integrations()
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
    api_token: str | None = None,
    admin_token: str | None = None,
    require_auth: bool = False,
) -> HTTPServer:
    """Create the dashboard plus authenticated edge/admin HTTP endpoints."""
    if not (0 <= port <= 65535):
        raise ValueError("port must be between 0 and 65535")

    allowed_rejections = {
        (400, "invalid_content_length"),
        (400, "invalid_request_body_size"),
        (400, "invalid_edge_request"),
        (401, "unauthorized"),
        (403, "forbidden"),
        (404, "not_found"),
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

    BaseHandler = make_handler(
        runtime.dashboard_provider,
        api_token=api_token,
        admin_token=admin_token,
        require_auth=require_auth,
    )

    class RuntimeHandler(BaseHandler):
        def do_POST(self) -> None:  # noqa: N802 - stdlib handler contract
            path = urlparse(self.path).path

            if path == "/api/admin/resume-recovery":
                if not self._authenticate(required_role="admin"):
                    return
                if runtime.pipeline.recovery_manager is None:
                    self._send(503, {"error": "recovery_manager_unavailable"})
                    return
                outcomes = {
                    rid: rec.to_dict()
                    for rid, rec in runtime.pipeline.recovery_manager.resume_pending_recoveries().items()
                }
                audit_trail = getattr(runtime, "audit_trail", None)
                if audit_trail is not None and outcomes:
                    audit_trail.record({"event_type": "RECOVERY_RESUME", "outcomes": outcomes})
                self._send(200, {"outcomes": outcomes})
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

            if not self._authenticate(required_role="reader"):
                return

            content_type = self.headers.get("Content-Type", "")
            if "application/json" not in content_type.lower():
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
                response = runtime.submit_edge_request(payload)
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

    return _RuntimeHTTPServer((host, port), RuntimeHandler, runtime)
