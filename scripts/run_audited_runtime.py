"""Run the local SentinelAgent runtime with a durable security audit trail."""
from __future__ import annotations

import argparse
import json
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
from sentinelagent.approval_security import Approval, ApprovalSecurityEngine  # noqa: E402
from sentinelagent.distributed_workers import SharedCoordinationStore  # noqa: E402
from sentinelagent.env_loader import load_env_file, strip_env_value  # noqa: E402
from sentinelagent.falkordb_graph import (  # noqa: E402
    FalkorDBConfig,
    FalkorDBInteractionGraph,
    FalkorDBUnavailableError,
)
from sentinelagent.kafka_adapter import (  # noqa: E402
    KafkaConfig,
    KafkaEventConsumer,
    KafkaEventPublisher,
    KafkaUnavailable,
    ensure_kafka_topic,
)
from sentinelagent.live_dashboard import LiveDashboardSnapshotProvider  # noqa: E402
from sentinelagent.models import utc_now  # noqa: E402
from sentinelagent.opa_client import OPAConfig, OPAPolicyEngine  # noqa: E402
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


def _build_orchestration_audit_event(
    event: dict[str, Any],
) -> dict[str, Any] | None:
    """Build a metadata-only audit record for LangGraph orchestration lifecycle events."""
    event_type = event.get("event_type")
    if not isinstance(event_type, str) or not event_type.startswith("ORCHESTRATION_"):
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
        "workflow_id": _safe_text(event.get("workflow_id")),
        "request_id": _safe_text(event.get("request_id")),
        "trace_id": _safe_text(event.get("trace_id")),
        "edge_id": _safe_text(event.get("edge_id")),
        "source_runtime_id": _safe_text(source.get("runtime_id")),
        "target_runtime_id": _safe_text(target.get("runtime_id")),
        "status": _safe_text(event.get("status")),
        "attempt": event.get("attempt"),
        "decision": _safe_text(event.get("decision")),
        "reason": _safe_text(event.get("decision_reason")),
        "error_type": _safe_text(event.get("error_type")),
    }


def _build_runtime_audit_event(
    event: dict[str, Any],
) -> dict[str, Any] | None:
    """Route events to their dedicated audit-record builders."""
    if event.get("event_type") == "INTER_AGENT_REQUEST":
        return _build_edge_audit_event(event)
    if event.get("event_type") == "APPROVAL_VERIFICATION":
        return _build_approval_audit_event(event)
    orchestration_event = _build_orchestration_audit_event(event)
    if orchestration_event is not None:
        return orchestration_event

    return _build_interaction_failure_audit_event(event)


def _build_analysis_audit_event(result: dict[str, Any]) -> dict[str, Any]:
    """Persist decision metadata alongside the successful batch acknowledgment."""
    decisions = result.get("policy_decisions_json", {})
    return {
        "event_type": "BATCH_SECURITY_DECISIONS",
        "captured_at": utc_now(),
        "policy_decisions": {
            runtime_id: {
                "risk_score": decision.get("risk_score"),
                "risk_level": decision.get("risk_level"),
                "action": decision.get("action"),
                "reasons": decision.get("reasons"),
            }
            for runtime_id, decision in decisions.items()
        },
        "enforced_actions": result.get("enforced_actions", {}),
        "replacement_runtime_ids": result.get("replacement_runtime_ids", {}),
        "recovery_states": {
            runtime_id: {"state": recovery["state"], "attempt": recovery["attempt"]}
            for runtime_id, recovery in result.get("recovery_results", {}).items()
        },
    }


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
            analysis_audit_factory=_build_analysis_audit_event,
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

        if "orchestrator_checkpoint_db" not in kwargs:
            audit_database_path = getattr(audit_trail, "database_path", None)
            if (
                audit_database_path is not None
                and str(audit_database_path) != ":memory:"
            ):
                kwargs["orchestrator_checkpoint_db"] = (
                    Path(audit_database_path).with_name("orchestrator-checkpoints.sqlite3")
                )

        if "edge_replay_database_path" not in kwargs:
            audit_database_path = getattr(audit_trail, "database_path", None)
            if (
                audit_database_path is not None
                and str(audit_database_path) != ":memory:"
            ):
                kwargs["edge_replay_database_path"] = (
                    Path(audit_database_path).with_name("edge-replay.sqlite3")
                )

        if "benchmark_state_path" not in kwargs:
            audit_database_path = getattr(audit_trail, "database_path", None)
            if (
                audit_database_path is not None
                and str(audit_database_path) != ":memory:"
            ):
                kwargs["benchmark_state_path"] = (
                    Path(audit_database_path).with_name("benchmarks.json")
                )

        if "external_grants_database_path" not in kwargs:
            audit_database_path = getattr(audit_trail, "database_path", None)
            if (
                audit_database_path is not None
                and str(audit_database_path) != ":memory:"
            ):
                kwargs["external_grants_database_path"] = (
                    Path(audit_database_path).with_name("external-grants.sqlite3")
                )
        kwargs.setdefault("external_audit_trail", audit_trail)

        super().__init__(
            registry,
            event_stream=event_stream,
            audit_provider=self.audit_trail.list_recent,
            on_worker_batch_applied=self._audit_worker_batch_decisions,
            **kwargs,
        )
        # Preserve coordination_store and live kafka_status wiring from super()
        self.dashboard_provider = LiveDashboardSnapshotProvider(
            self.pipeline,
            self.registry,
            audit_provider=self.audit_trail.list_recent,
            coordination_store=self.coordination_store,
            kafka_status_provider=self.kafka_status_snapshot,
            runtime_info_provider=self._dashboard_runtime_info,
        )

    def _audit_worker_batch_decisions(
        self,
        batch_id: str,
        worker_id: str,
        result: dict[str, Any],
    ) -> None:
        """Persist BATCH_SECURITY_DECISIONS when a distributed worker batch is coordinated."""
        event = _build_analysis_audit_event(result)
        event["batch_id"] = batch_id
        event["worker_id"] = worker_id
        self.audit_trail.record(event)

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



def load_approval_engine(
    config_path: Path, registry: AgentRegistry, state_dir: Path
) -> ApprovalSecurityEngine:
    """Load public issuer keys and explicit operation scopes."""
    config = json.loads(config_path.read_text(encoding="utf-8"))
    if not isinstance(config, dict) or set(config) != {"issuers"}:
        raise ValueError("Approval configuration requires an issuers object")
    issuers = config["issuers"]
    if not isinstance(issuers, dict) or not issuers:
        raise ValueError("issuers must be a non-empty object")

    keys = {}
    scopes = {}
    for runtime_id, settings in issuers.items():
        if not isinstance(settings, dict) or set(settings) != {"public_key_hex", "scopes"}:
            raise ValueError("Each issuer requires public_key_hex and scopes")
        public_key = settings["public_key_hex"]
        if not isinstance(public_key, str) or len(public_key) != 64:
            raise ValueError("public_key_hex must contain 64 hexadecimal characters")
        keys[runtime_id] = bytes.fromhex(public_key)
        scopes[runtime_id] = settings["scopes"]

    return ApprovalSecurityEngine(
        registry, keys, scopes, state_dir / "approval-replay.sqlite3"
    )


def run_operation_file(runtime: AuditedLocalSentinelRuntime, request: Path) -> int:
    """Submit one signed message operation as a trusted local caller."""
    payload = json.loads(request.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or set(payload) != {
        "approval", "operation", "request_id", "trace_id"
    }:
        raise ValueError("Operation file requires approval, operation, request_id and trace_id")
    if not isinstance(payload["approval"], dict) or not isinstance(payload["operation"], dict):
        raise ValueError("approval and operation must be objects")
    for field in ("request_id", "trace_id"):
        if not isinstance(payload[field], str) or not payload[field].strip():
            raise ValueError(f"{field} must be a non-empty string")
    result = runtime.run_approved_operation(
        Approval(**payload["approval"]),
        payload["operation"],
        requested_permission="message:send",
        request_id=payload["request_id"],
        trace_id=payload["trace_id"],
    )
    print(json.dumps({
        "accepted": result.accepted,
        "approval": result.approval_decision.to_dict(),
    }, sort_keys=True))
    return 0 if result.accepted else 1


def run_kafka_coordinator(
    runtime: AuditedLocalSentinelRuntime,
    config_path: Path | None = None,
    *,
    kafka_config: KafkaConfig | None = None,
    ensure_topic: bool = False,
) -> None:
    """Run one broker consumer and one owner of the durable analysis state."""
    dlq_publisher: KafkaEventPublisher | None = None
    if kafka_config is not None:
        if ensure_topic:
            ensure_kafka_topic(kafka_config)
            if kafka_config.dlq_topic:
                ensure_kafka_topic(kafka_config, topic_name=kafka_config.dlq_topic)
        consumer = KafkaEventConsumer.from_config(kafka_config)
        if kafka_config.dlq_topic:
            dlq_publisher = KafkaEventPublisher(
                bootstrap_servers=kafka_config.bootstrap_servers,
                topic=kafka_config.dlq_topic,
                client_id=f"{kafka_config.client_id}-dlq",
                connection_options=kafka_config._security_options(),
            )
    else:
        assert config_path is not None
        config = json.loads(config_path.read_text(encoding="utf-8"))
        if not isinstance(config, dict):
            raise ValueError("Kafka coordinator configuration must be an object")
        fields = ("bootstrap_servers", "group_id", "topic")
        extras = set(config) - {*fields, "connection_options", "dlq_topic"}
        if extras or any(not isinstance(config.get(field), str) for field in fields):
            raise ValueError("Kafka configuration requires bootstrap_servers, group_id and topic")
        options = config.get("connection_options", {})
        if not isinstance(options, dict):
            raise ValueError("connection_options must be an object")
        consumer = KafkaEventConsumer(
            **{field: config[field] for field in fields},
            connection_options=options,
        )
        dlq_topic = config.get("dlq_topic")
        if isinstance(dlq_topic, str) and dlq_topic.strip():
            dlq_publisher = KafkaEventPublisher(
                bootstrap_servers=config["bootstrap_servers"],
                topic=dlq_topic.strip(),
                client_id="sentinel-coordinator-dlq",
                connection_options=options,
            )

    prev_consumer = runtime.kafka_consumer
    prev_dlq_publisher = runtime.kafka_dlq_publisher
    runtime.kafka_consumer = consumer
    if dlq_publisher is not None:
        runtime.kafka_dlq_publisher = dlq_publisher
    try:
        while True:
            runtime.poll_distributed_coordination()
            if not (runtime.dispatch_to_workers and runtime.coordination_store is not None):
                runtime.pipeline.process_pending_events()
            runtime.poll_kafka_intake(max_messages=1)
    finally:
        runtime.kafka_consumer = prev_consumer
        runtime.kafka_dlq_publisher = prev_dlq_publisher
        if dlq_publisher is not None:
            try:
                dlq_publisher.flush(timeout=1.0)
            except Exception as exc:
                logging.warning("kafka_dlq_publisher_flush_error error_type=%s", type(exc).__name__)
        consumer.close()


def main() -> int:
    pre_parser = argparse.ArgumentParser(add_help=False)
    pre_parser.add_argument("--env-file", type=Path, default=ROOT / ".env")
    pre_parser.add_argument("--no-env-file", action="store_true")
    pre_args, _ = pre_parser.parse_known_args()
    env_load_stats: dict[str, int] | None = None
    if not pre_args.no_env_file:
        env_path = pre_args.env_file.resolve()
        if env_path.is_file():
            env_load_stats = load_env_file(env_path, override=False)

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--env-file",
        type=Path,
        default=ROOT / ".env",
        help="Path to .env file loaded before applying CLI defaults (existing env vars win)",
    )
    parser.add_argument(
        "--no-env-file",
        action="store_true",
        help="Skip automatic loading of .env file",
    )
    parser.add_argument(
        "--check-env",
        action="store_true",
        help="Validate SentinelAgent auth/crypto configuration without printing secrets and exit",
    )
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
    parser.add_argument("--approval-config", type=Path, help="Trusted public keys and scopes")
    parser.add_argument(
        "--runtime-secrets-config",
        type=Path,
        default=None,
        help="Optional JSON file mapping runtime_agent_id to caller HMAC secrets",
    )
    parser.add_argument(
        "--operator-keys-config",
        type=Path,
        default=None,
        help="Optional JSON file mapping operator key_id to trusted Ed25519 public key",
    )
    parser.add_argument(
        "--coordination-db",
        type=Path,
        default=None,
        help="Shared coordination SQLite WAL database for distributed workers",
    )
    parser.add_argument(
        "--no-coordination-db",
        action="store_true",
        help="Disable shared worker coordination database",
    )
    parser.add_argument(
        "--worker-dispatch",
        action="store_true",
        default=os.getenv("SENTINEL_WORKER_DISPATCH", "false").strip().lower() in {"1", "true", "yes"},
        help="Enqueue runtime events to SharedCoordinationStore for external SentinelWorker processes",
    )
    parser.add_argument(
        "--enable-kafka",
        action="store_true",
        default=bool(os.getenv("KAFKA_BOOTSTRAP_SERVERS")),
        help="Attach Kafka publisher and non-blocking consumer to HTTP runtime",
    )
    parser.add_argument(
        "--enable-opa",
        action="store_true",
        default=bool(os.getenv("OPA_URL")),
        help="Evaluate security policies via external OPA server (OPA_* env vars)",
    )
    parser.add_argument(
        "--enable-falkordb",
        action="store_true",
        default=bool(os.getenv("FALKORDB_HOST")),
        help="Enable FalkorDB graph persistence and queries (FALKORDB_* env vars)",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--approved-operation", type=Path, help="Run a signed local operation file")
    mode.add_argument("--kafka-consumer-config", type=Path, help="Run a Kafka intake coordinator")
    mode.add_argument("--kafka-from-env", action="store_true", help="Run headless Kafka coordinator from KAFKA_* env vars")
    mode.add_argument("--resume-recovery", action="store_true", help="Resume interrupted recovery records")
    args = parser.parse_args()
    if args.approved_operation and not args.approval_config:
        parser.error("--approved-operation requires --approval-config")
    if args.batch_size <= 0 or args.max_wait_seconds <= 0:
        parser.error("--batch-size and --max-wait-seconds must be greater than zero")
    if not 0 <= args.port <= 65535:
        parser.error("--port must be between 0 and 65535")

    external_runtime_secrets = None
    if args.runtime_secrets_config is not None:
        loaded_rt = json.loads(args.runtime_secrets_config.resolve().read_text(encoding="utf-8"))
        if not isinstance(loaded_rt, dict):
            parser.error("--runtime-secrets-config must contain a JSON object")
        external_runtime_secrets = loaded_rt
    else:
        raw_rt_env = strip_env_value(os.getenv("SENTINEL_RUNTIME_SECRETS_JSON"))
        if raw_rt_env:
            os.environ["SENTINEL_RUNTIME_SECRETS_JSON"] = raw_rt_env

    external_operator_keys = None
    if args.operator_keys_config is not None:
        loaded_keys = json.loads(args.operator_keys_config.resolve().read_text(encoding="utf-8"))
        if not isinstance(loaded_keys, dict):
            parser.error("--operator-keys-config must contain a JSON object")
        external_operator_keys = loaded_keys
    else:
        raw_ok_env = strip_env_value(os.getenv("SENTINEL_OPERATOR_PUBLIC_KEYS_JSON"))
        if raw_ok_env:
            os.environ["SENTINEL_OPERATOR_PUBLIC_KEYS_JSON"] = raw_ok_env

    api_token = strip_env_value(os.getenv("SENTINEL_API_TOKEN")) or None
    admin_token = strip_env_value(os.getenv("SENTINEL_ADMIN_TOKEN")) or None
    require_auth = (
        strip_env_value(os.getenv("SENTINEL_REQUIRE_AUTH")).lower() in {"1", "true", "yes"}
        or args.host not in {"127.0.0.1", "localhost", "::1"}
    )

    if args.check_env:
        ext_rt_configured = bool(
            external_runtime_secrets or strip_env_value(os.getenv("SENTINEL_RUNTIME_SECRETS_JSON"))
        )
        ext_keys_configured = bool(
            external_operator_keys or strip_env_value(os.getenv("SENTINEL_OPERATOR_PUBLIC_KEYS_JSON"))
        )
        diag = {
            "env_file_loaded": env_load_stats is not None,
            "require_auth": require_auth,
            "api_token_configured": bool(api_token),
            "admin_token_configured": bool(admin_token),
            "external_runtime_secrets_configured": ext_rt_configured,
            "external_operator_keys_configured": ext_keys_configured,
        }
        print(json.dumps(diag, sort_keys=True))
        if require_auth and not (api_token or admin_token):
            return 2
        return 0

    if args.host not in {"127.0.0.1", "localhost", "::1"} and not api_token:
        logging.warning("Non-loopback bind requested without SENTINEL_API_TOKEN. Set SENTINEL_API_TOKEN and SENTINEL_ADMIN_TOKEN.")

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    args.state_dir.mkdir(parents=True, exist_ok=True)
    registry = AgentRegistry(database_path=args.state_dir / "agent-registry.sqlite3")
    audit = PersistentAuditTrail(args.state_dir / "audit-trail.sqlite3")
    server = None
    interaction_store = None
    approval_engine = None
    coord_store = None
    falkordb_graph = None
    kafka_publisher = None
    kafka_consumer = None
    kafka_dlq_publisher = None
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

        if args.approval_config and interaction_store is None:
            parser.error("--approval-config requires an encrypted interaction store")
        inserted = seed_missing_agents(registry, args.config.resolve())
        logging.info("Loaded registry; newly registered local agents=%d", inserted)
        if args.approval_config:
            try:
                approval_engine = load_approval_engine(args.approval_config, registry, args.state_dir)
            except (OSError, TypeError, ValueError):
                parser.error("Invalid approval configuration")

        policy_engine = None
        if args.enable_opa:
            opa_config = OPAConfig.from_env()
            policy_engine = OPAPolicyEngine(
                opa_config,
                registry=registry,
                audit_sink=audit.record,
            )
            logging.info("OPA policy engine enabled endpoint=%s", opa_config.endpoint)

        if args.enable_falkordb:
            try:
                falkordb_graph = FalkorDBInteractionGraph(FalkorDBConfig.from_env())
                healthy = falkordb_graph.health_check()
                logging.info(
                    "FalkorDB integration initialized host=%s:%d healthy=%s",
                    falkordb_graph.config.host,
                    falkordb_graph.config.port,
                    healthy,
                )
            except FalkorDBUnavailableError as exc:
                logging.warning("FalkorDB driver unavailable (%s); continuing with in-memory graph", exc)
                falkordb_graph = None

        if not args.no_coordination_db:
            coord_path = args.coordination_db or Path(
                os.getenv("SENTINEL_COORDINATION_DB", str(args.state_dir / "coordination.sqlite3"))
            )
            coord_store = SharedCoordinationStore(coord_path)
            logging.info("Shared coordination store initialized path=%s worker_dispatch=%s", coord_path, args.worker_dispatch)

        if args.enable_kafka and not (args.kafka_consumer_config or args.kafka_from_env):
            try:
                kcfg = KafkaConfig.from_env()
                try:
                    ensure_kafka_topic(kcfg)
                    if kcfg.dlq_topic:
                        ensure_kafka_topic(kcfg, topic_name=kcfg.dlq_topic)
                except Exception as topic_exc:
                    logging.warning("Kafka topic ensure deferred/failed: %s", type(topic_exc).__name__)
                kafka_publisher = KafkaEventPublisher.from_config(kcfg)
                kafka_consumer = KafkaEventConsumer.from_config(kcfg)
                if kcfg.dlq_topic:
                    kafka_dlq_publisher = KafkaEventPublisher(
                        bootstrap_servers=kcfg.bootstrap_servers,
                        topic=kcfg.dlq_topic,
                        client_id=f"{kcfg.client_id}-dlq",
                        connection_options=kcfg._security_options(),
                    )
                logging.info(
                    "Kafka transport attached bootstrap=%s topic=%s dlq_topic=%s",
                    kcfg.bootstrap_servers,
                    kcfg.topic,
                    kcfg.dlq_topic,
                )
            except KafkaUnavailable as exc:
                logging.warning("Kafka client unavailable (%s); continuing without Kafka", exc)

        runtime = AuditedLocalSentinelRuntime(
            registry,
            audit,
            batch_size=args.batch_size,
            max_wait_seconds=args.max_wait_seconds,
            interaction_store=interaction_store,
            approval_security_engine=approval_engine,
            policy_engine=policy_engine,
            falkordb_graph=falkordb_graph,
            coordination_store=coord_store,
            dispatch_to_workers=args.worker_dispatch,
            kafka_publisher=kafka_publisher,
            kafka_consumer=kafka_consumer,
            kafka_dlq_publisher=kafka_dlq_publisher,
            external_runtime_secrets=external_runtime_secrets,
            external_operator_public_keys=external_operator_keys,
            external_grant_ttl_seconds=float(os.getenv("SENTINEL_EXTERNAL_GRANT_TTL_SECONDS", "30.0")),
        )
        if args.approved_operation:
            try:
                return run_operation_file(runtime, args.approved_operation)
            except (OSError, TypeError, ValueError):
                parser.error("Invalid approved-operation file")
        if args.kafka_consumer_config:
            try:
                run_kafka_coordinator(runtime, args.kafka_consumer_config)
            except KafkaUnavailable as exc:
                parser.error(str(exc))
            return 0
        if args.kafka_from_env:
            try:
                run_kafka_coordinator(
                    runtime,
                    kafka_config=KafkaConfig.from_env(),
                    ensure_topic=True,
                )
            except KafkaUnavailable as exc:
                parser.error(str(exc))
            return 0
        if args.resume_recovery:
            recoveries = runtime.pipeline.recovery_manager.resume_pending_recoveries()
            outcomes = {runtime_id: record.to_dict() for runtime_id, record in recoveries.items()}
            if outcomes:
                audit.record({"event_type": "RECOVERY_RESUME", "outcomes": outcomes})
            print(json.dumps(outcomes, sort_keys=True))
            return int(any(record.state.value == "FAILED" for record in recoveries.values()))

        def audit_http_rejection(status: int, error_code: str) -> None:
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

        if require_auth and not (api_token or admin_token):
            parser.error(
                "SENTINEL_REQUIRE_AUTH=true (or non-loopback host) requires SENTINEL_API_TOKEN or "
                "SENTINEL_ADMIN_TOKEN in environment or .env"
            )
        if env_load_stats is not None:
            logging.info(
                "Loaded .env configuration (keys=%d loaded=%d kept_existing=%d)",
                env_load_stats["total_keys"],
                env_load_stats["loaded"],
                env_load_stats["kept_existing"],
            )
        server = create_runtime_server(
            runtime,
            host=args.host,
            port=args.port,
            rejection_callback=audit_http_rejection,
            api_token=api_token,
            admin_token=admin_token,
            require_auth=require_auth,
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
        if kafka_publisher is not None:
            try:
                kafka_publisher.flush(timeout=1.0)
            except Exception as exc:
                logging.warning("kafka_publisher_flush_error error_type=%s", type(exc).__name__)
        if kafka_dlq_publisher is not None:
            try:
                kafka_dlq_publisher.flush(timeout=1.0)
            except Exception as exc:
                logging.warning("kafka_dlq_publisher_flush_error error_type=%s", type(exc).__name__)
        if kafka_consumer is not None:
            try:
                kafka_consumer.close()
            except Exception as exc:
                logging.warning("kafka_consumer_close_error error_type=%s", type(exc).__name__)
        if coord_store is not None:
            try:
                coord_store.close()
            except Exception as exc:
                logging.warning("coord_store_close_error error_type=%s", type(exc).__name__)
        if falkordb_graph is not None:
            try:
                falkordb_graph.close()
            except Exception as exc:
                logging.warning("falkordb_close_error error_type=%s", type(exc).__name__)
        if interaction_store is not None:
            try:
                interaction_store.close()
            except Exception as exc:
                logging.error("interaction_store_close_error error_type=%s", type(exc).__name__)
        if approval_engine is not None:
            approval_engine.close()
        audit.close()
        registry.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
