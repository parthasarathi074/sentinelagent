"""Run the local SentinelAgent runtime with a durable security audit trail."""
from __future__ import annotations

import argparse
import logging
import os
import sys
from copy import deepcopy
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from run_live_runtime import seed_missing_agents  # noqa: E402
from sentinelagent.live_dashboard import LiveDashboardSnapshotProvider  # noqa: E402
from sentinelagent.models import utc_now  # noqa: E402
from sentinelagent.persistent_audit import PersistentAuditTrail  # noqa: E402
from sentinelagent.persistent_event_stream import PersistentEventStream  # noqa: E402
from sentinelagent.interaction_store import InteractionStore  # noqa: E402
from sentinelagent.registry import AgentRegistry  # noqa: E402
from sentinelagent.recovery_context import VerifiedRecoveryContextBuilder  # noqa: E402
from sentinelagent.runtime_server import LocalSentinelRuntime, create_runtime_server  # noqa: E402


def _safe_text(value: Any, max_length: int = 512) -> str | None:
    if not isinstance(value, str):
        return None
    return value[:max_length]
def _build_edge_audit_event(event: dict[str, Any]) -> dict[str, Any]:
    """Build an allowlisted authorization audit record from an edge event."""
    source = event.get("source_agent")
    target = event.get("target_agent")

    if not isinstance(source, dict):
        source = {}
    if not isinstance(target, dict):
        target = {}

    return {
        "event_type": "EDGE_AUTHORIZATION",
        "captured_at": utc_now(),
        "request_id": _safe_text(event.get("request_id")),
        "trace_id": _safe_text(event.get("trace_id")),
        "edge_id": _safe_text(event.get("edge_id")),
        "source_runtime_id": _safe_text(source.get("runtime_id")),
        "target_runtime_id": _safe_text(target.get("runtime_id")),
        "action": _safe_text(event.get("action")),
        "requested_permission": _safe_text(
            event.get("requested_permission")
        ),
        "resource_id": _safe_text(event.get("resource_id")),
        "payload_hash": _safe_text(event.get("payload_hash")),
        "decision": _safe_text(event.get("decision")),
        "reason": _safe_text(event.get("decision_reason")),
        "accepted": True,
        "event_queued": True,
    }




INTERACTION_FAILURE_EVENT_TYPES = {
    "AGENT_EXECUTION_FAILED",
    "AGENT_EXECUTION_TIMEOUT",
    "AGENT_RESPONSE_SERIALIZATION_FAILED",
    "INTERACTION_STORAGE_FAILED",
}


def _build_interaction_failure_audit_event(
    event: dict[str, Any],
) -> dict[str, Any] | None:
    """Build an allowlisted audit record for an agent execution failure."""
    event_type = event.get("event_type")

    if event_type not in INTERACTION_FAILURE_EVENT_TYPES:
        return None

    source = event.get("source_agent")
    target = event.get("target_agent")

    if not isinstance(source, dict):
        source = {}
    if not isinstance(target, dict):
        target = {}

    return {
        "event_type": event_type,
        "captured_at": _safe_text(event.get("timestamp")) or utc_now(),
        "request_id": _safe_text(event.get("request_id")),
        "trace_id": _safe_text(event.get("trace_id")),
        "edge_id": _safe_text(event.get("edge_id")),
        "source_runtime_id": _safe_text(source.get("runtime_id")),
        "target_runtime_id": _safe_text(target.get("runtime_id")),
        "payload_hash": _safe_text(event.get("payload_hash")),
        "failure_stage": _safe_text(event.get("failure_stage")),
        "failure_type": _safe_text(event.get("failure_type")),
    }


def _build_approval_audit_event(
    event: dict[str, Any],
) -> dict[str, Any] | None:
    """Build a metadata-only audit record for approval verification."""
    if event.get("event_type") != "APPROVAL_VERIFICATION":
        return None
    return {
        "event_type": "APPROVAL_VERIFICATION",
        "captured_at": _safe_text(event.get("timestamp")) or utc_now(),
        "approval_id": _safe_text(event.get("approval_id")),
        "issuer_runtime_id": _safe_text(event.get("issuer_runtime_id")),
        "subject_runtime_id": _safe_text(event.get("subject_runtime_id")),
        "request_id": _safe_text(event.get("request_id")),
        "trace_id": _safe_text(event.get("trace_id")),
        "operation_hash": _safe_text(event.get("operation_hash")),
        "decision": _safe_text(event.get("decision")),
        "reason": _safe_text(event.get("decision_reason")),
    }


def _build_runtime_audit_event(
    event: dict[str, Any],
) -> dict[str, Any] | None:
    """Route events to their dedicated audit-record builders."""
    if event.get("event_type") == "INTER_AGENT_REQUEST":
        return _build_edge_audit_event(event)
    if event.get("event_type") == "APPROVAL_VERIFICATION":
        return _build_approval_audit_event(event)

    return _build_interaction_failure_audit_event(event)


class AuditedLocalSentinelRuntime(LocalSentinelRuntime):
    """Local runtime that durably records every valid edge authorization result."""

    def __init__(self, registry: AgentRegistry, audit_trail: PersistentAuditTrail, **kwargs: Any) -> None:
        self.audit_trail = audit_trail
        self._recovery_context_manifests: dict[str, dict[str, Any]] = {}
        self._recovery_context_failures: dict[str, str] = {}
        event_stream = PersistentEventStream(
            audit_trail.database_path,
            audit_trail=audit_trail,
            audit_event_factory=_build_runtime_audit_event,
        )

        if "recovery_database_path" not in kwargs:
            audit_database_path = getattr(audit_trail, "database_path", None)
            if (
                audit_database_path is not None
                and str(audit_database_path) != ":memory:"
            ):
                kwargs["recovery_database_path"] = (
                    Path(audit_database_path).with_name("recovery.sqlite3")
                )

        super().__init__(
            registry,
            event_stream=event_stream,
            **kwargs,
        )
        # The provider must use the same pipeline and registry instances as the
        # request handler so the dashboard shows both live state and durable logs.
        self.dashboard_provider = LiveDashboardSnapshotProvider(
            self.pipeline,
            self.registry,
            audit_provider=self.audit_trail.list_recent,
        )

    def build_recovery_context_manifest(
        self, old_runtime_id: str, replacement_runtime_id: str, *, limit: int = 1000
    ) -> dict[str, Any]:
        """Build verified, redacted context for review; never replay it."""
        if self.interaction_store is None:
            raise RuntimeError("Recovery context requires encrypted interaction storage")
        builder = VerifiedRecoveryContextBuilder(
            self.registry, self.interaction_store, self.audit_trail
        )
        return builder.build(
            old_runtime_id, replacement_runtime_id, limit=limit
        )


    def _on_runtime_replacement(
        self, old_runtime_id: str, replacement_runtime_id: str
    ) -> None:
        """Refresh the runtime, then retain only verified review-only context."""
        super()._on_runtime_replacement(
            old_runtime_id, replacement_runtime_id
        )

        if self.interaction_store is None:
            self._recovery_context_manifests.pop(replacement_runtime_id, None)
            self._recovery_context_failures[replacement_runtime_id] = (
                "InteractionStoreUnavailable"
            )
            return

        try:
            manifest = self.build_recovery_context_manifest(
                old_runtime_id, replacement_runtime_id
            )

            if (
                not isinstance(manifest, dict)
                or manifest.get("evidence_status") != "VERIFIED"
                or manifest.get("restoration_mode")
                != "REVIEW_ONLY_NOT_EXECUTED"
                or manifest.get("automatic_replay") is not False
            ):
                raise ValueError(
                    "Recovery context did not meet the verification contract"
                )

        except Exception as exc:
            self._recovery_context_manifests.pop(replacement_runtime_id, None)
            self._recovery_context_failures[replacement_runtime_id] = (
                type(exc).__name__
            )
            logging.warning(
                "recovery_context_unavailable "
                "old_runtime_id=%s replacement_runtime_id=%s error_type=%s",
                old_runtime_id,
                replacement_runtime_id,
                type(exc).__name__,
            )
            return

        self._recovery_context_manifests[replacement_runtime_id] = deepcopy(
            manifest
        )
        self._recovery_context_failures.pop(replacement_runtime_id, None)

    @property
    def recovery_context_manifests(self) -> dict[str, dict[str, Any]]:
        """Return isolated copies of verified, review-only recovery manifests."""
        return deepcopy(self._recovery_context_manifests)

    @property
    def recovery_context_failures(self) -> dict[str, str]:
        """Return replacement IDs and failure types, without exposing error data."""
        return dict(self._recovery_context_failures)

    def submit_edge_request(self, payload: dict[str, Any]) -> dict[str, Any]:
        try:
            response = super().submit_edge_request(payload)
        except Exception as exc:
            try:
                self.audit_trail.record({
                    "event_type": "EDGE_REQUEST_ERROR",
                    "captured_at": utc_now(),
                    "request_id": _safe_text(payload.get("request_id")),
                    "edge_id": _safe_text(payload.get("edge_id")),
                    "error_type": type(exc).__name__,
                })
            except Exception as audit_exc:
                logging.error(
                    "sentinel_runtime_error_audit_error "
                    "original_error_type=%s audit_error_type=%s",
                    type(exc).__name__,
                    type(audit_exc).__name__,
                )
            raise
        return response



def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default=os.getenv("SENTINEL_DASHBOARD_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.getenv("SENTINEL_DASHBOARD_PORT", "8765")))
    parser.add_argument("--batch-size", type=int, default=10)
    parser.add_argument("--max-wait-seconds", type=float, default=1.0)
    parser.add_argument(
        "--state-dir",
        type=Path,
        default=Path(os.getenv("SENTINEL_STATE_DIR", str(Path.home() / ".sentinelagent" / "runtime"))),
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=ROOT / "config" / "local-agents.example.json",
        help="JSON config used only to register missing local agents",
    )
    args = parser.parse_args()
    if args.batch_size <= 0 or args.max_wait_seconds <= 0:
        parser.error("--batch-size and --max-wait-seconds must be greater than zero")
    if not 0 <= args.port <= 65535:
        parser.error("--port must be between 0 and 65535")
    if args.host not in {"127.0.0.1", "localhost", "::1"}:
        logging.warning("Non-loopback bind requested. Add authentication/TLS before network exposure.")

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    args.state_dir.mkdir(parents=True, exist_ok=True)
    registry = AgentRegistry(database_path=args.state_dir / "agent-registry.sqlite3")
    audit = PersistentAuditTrail(args.state_dir / "audit-trail.sqlite3")
    server = None
    interaction_store = None
    runtime = None
    try:
        encryption_key_hex = os.getenv("SENTINEL_INTERACTION_ENCRYPTION_KEY")
        if encryption_key_hex:
            if len(encryption_key_hex) != 64:
                parser.error(
                    "SENTINEL_INTERACTION_ENCRYPTION_KEY must be 64 hexadecimal characters"
                )
            try:
                encryption_key = bytes.fromhex(encryption_key_hex)
            except ValueError:
                parser.error(
                    "SENTINEL_INTERACTION_ENCRYPTION_KEY must contain only hexadecimal characters"
                )

            key_id = os.getenv("SENTINEL_INTERACTION_KEY_ID", "local-dev-key-1").strip()
            if not key_id:
                parser.error("SENTINEL_INTERACTION_KEY_ID must not be empty")

            interaction_store = InteractionStore(
                args.state_dir / "interactions.sqlite3",
                encryption_key=encryption_key,
                key_id=key_id,
            )
            logging.info("Encrypted agent interaction storage enabled; key_id=%s", key_id)
        else:
            logging.info("Agent interactions disabled; set SENTINEL_INTERACTION_ENCRYPTION_KEY to enable them")

        inserted = seed_missing_agents(registry, args.config.resolve())
        logging.info("Loaded registry; newly registered local agents=%d", inserted)
        runtime = AuditedLocalSentinelRuntime(
            registry,
            audit,
            batch_size=args.batch_size,
            max_wait_seconds=args.max_wait_seconds,
            interaction_store=interaction_store,
        )

        def audit_http_rejection(status: int, error_code: str) -> None:
            allowed_rejections = {
                (400, "invalid_content_length"),
                (400, "invalid_request_body_size"),
                (400, "invalid_edge_request"),
                (404, "not_found"),
                (413, "invalid_request_body_size"),
                (415, "content_type_must_be_application_json"),
            }

            if (status, error_code) not in allowed_rejections:
                return

            runtime.audit_trail.record(
                {
                    "event_type": "HTTP_REQUEST_REJECTED",
                    "captured_at": utc_now(),
                    "http_status": status,
                    "error_code": error_code,
                }
            )

        server = create_runtime_server(
            runtime,
            host=args.host,
            port=args.port,
            rejection_callback=audit_http_rejection,
        )
        logging.info(
            "Audited SentinelAgent runtime listening on http://%s:%d",
            args.host,
            server.server_address[1],
        )
        logging.info(
            "Durable security audit database: %s",
            args.state_dir / "audit-trail.sqlite3",
        )
        logging.info(
            "Dashboard: http://%s:%d/ | Submit edge events: POST /api/edge-requests",
            args.host,
            server.server_address[1],
        )
        server.serve_forever(poll_interval=0.1)

    except KeyboardInterrupt:
        logging.info("Shutdown requested")
    finally:
        if server is not None:
            server.server_close()
        if runtime is not None:
            try:
                runtime.close()
            except Exception as exc:
                logging.error("runtime_close_error error_type=%s", type(exc).__name__)
        if interaction_store is not None:
            try:
                interaction_store.close()
            except Exception as exc:
                logging.error("interaction_store_close_error error_type=%s", type(exc).__name__)
        audit.close()
        registry.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
