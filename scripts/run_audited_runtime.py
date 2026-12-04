"""Run the local SentinelAgent runtime with a durable security audit trail."""
from __future__ import annotations

import argparse
import json
import logging
import os
import ssl
import sys
import time
from copy import deepcopy
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from run_live_runtime import seed_missing_agents  # noqa: E402
from sentinelagent.approval_security import Approval, ApprovalSecurityEngine  # noqa: E402
from sentinelagent.checkpoint_workflow import CheckpointWorkflow  # noqa: E402
from sentinelagent.data_lineage import data_operation_evidence  # noqa: E402
from sentinelagent.edge_admission import EdgeAdmission  # noqa: E402
from sentinelagent.kafka_adapter import (  # noqa: E402
    KafkaEventConsumer,
    KafkaEventExporter,
    KafkaEventPublisher,
    KafkaUnavailable,
)
from sentinelagent.lifecycle_authority import RemoteLifecycleAuthority  # noqa: E402
from sentinelagent.live_dashboard import LiveDashboardSnapshotProvider  # noqa: E402
from sentinelagent.models import utc_now  # noqa: E402
from sentinelagent.opa_policy import OPAPolicyEngine  # noqa: E402
from sentinelagent.persistent_audit import PersistentAuditTrail  # noqa: E402
from sentinelagent.persistent_event_stream import PersistentEventStream  # noqa: E402
from sentinelagent.interaction_store import InteractionStore  # noqa: E402
from sentinelagent.registry import AgentRegistry  # noqa: E402
from sentinelagent.runtime_credentials import RuntimeCredentialAuthority  # noqa: E402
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
    if event.get("event_type") in ("DATA_READ", "DATA_WRITE"):
        return {**data_operation_evidence(event), "captured_at": utc_now()}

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


def load_kafka_config(config_path: Path, *, worker: bool = False) -> dict[str, Any]:
    config = json.loads(config_path.read_text(encoding="utf-8"))
    if not isinstance(config, dict):
        raise ValueError("Kafka coordinator configuration must be an object")
    fields = ["bootstrap_servers", "group_id", "topic"]
    if worker:
        fields.append("output_topic")
    extras = set(config) - {*fields, "connection_options"}
    if extras or any(
        not isinstance(config.get(field), str) or not config[field].strip()
        for field in fields
    ):
        raise ValueError(f"Kafka configuration requires {', '.join(fields)}")
    options = config.get("connection_options", {})
    if not isinstance(options, dict):
        raise ValueError("connection_options must be an object")
    return config


def run_kafka_worker(config_path: Path) -> None:
    """Share intake across consumer-group members and forward validated events."""
    config = load_kafka_config(config_path, worker=True)
    output_topic = config.pop("output_topic")
    if output_topic == config["topic"]:
        raise ValueError("Worker input and output topics must differ")
    publisher = KafkaEventPublisher(
        config["bootstrap_servers"],
        output_topic,
        connection_options=config.get("connection_options"),
    )
    consumer = KafkaEventConsumer(**config)
    try:
        while True:
            consumer.forward_next(publisher)
    finally:
        consumer.close()


def run_kafka_coordinator(runtime: AuditedLocalSentinelRuntime, config_path: Path) -> None:
    """Run one broker consumer and one owner of the durable analysis state."""
    consumer = KafkaEventConsumer(**load_kafka_config(config_path))
    try:
        while True:
            runtime.pipeline.process_pending_events()
            consumer.stage_next(runtime.pipeline.event_stream, timeout=0.1)
    finally:
        consumer.close()


def run_kafka_exporter(config_path: Path, state_dir: Path) -> None:
    config = json.loads(config_path.read_text(encoding="utf-8"))
    if not isinstance(config, dict) or set(config) - {
        "bootstrap_servers", "topic", "connection_options"
    }:
        raise ValueError("Invalid Kafka exporter configuration")
    publisher = KafkaEventPublisher(**config)
    exporter = KafkaEventExporter(
        state_dir / "audit-trail.sqlite3", state_dir / "kafka-export.sqlite3", publisher
    )
    try:
        while True:
            if not exporter.publish_next():
                time.sleep(0.1)
    finally:
        exporter.close()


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
    parser.add_argument("--approval-config", type=Path, help="Trusted public keys and scopes")
    parser.add_argument("--opa-url", default=os.getenv("SENTINEL_OPA_URL"))
    parser.add_argument("--edge-rules", type=Path, help="Action, resource and quota configuration")
    parser.add_argument("--tls-cert", type=Path)
    parser.add_argument("--tls-key", type=Path)
    parser.add_argument("--serve-lifecycle-authority", action="store_true")
    parser.add_argument("--lifecycle-url", help="Authoritative HTTPS origin for this Edge host")
    parser.add_argument("--lifecycle-ca", help="CA trust file for the lifecycle authority")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--approved-operation", type=Path, help="Run a signed local operation file")
    mode.add_argument("--kafka-consumer-config", type=Path, help="Run a Kafka intake coordinator")
    mode.add_argument("--kafka-worker-config", type=Path, help="Run a partitioned Kafka intake worker")
    mode.add_argument("--kafka-export-config", type=Path, help="Publish committed local telemetry")
    mode.add_argument("--resume-recovery", action="store_true", help="Resume interrupted recovery records")
    mode.add_argument("--start-workflow", type=Path, help="Checkpoint a local UTF-8 message for review")
    mode.add_argument("--resume-workflow", metavar="ID", help="Resolve a pending workflow checkpoint")
    mode.add_argument("--issue-runtime-token", metavar="RUNTIME_ID")
    parser.add_argument("--runtime-token-out", type=Path)
    parser.add_argument("--rotate-runtime-token", action="store_true")
    parser.add_argument("--workflow-id")
    parser.add_argument("--workflow-decision", choices=("allow", "deny"))
    args = parser.parse_args()
    service_token = os.getenv("SENTINEL_LIFECYCLE_SERVICE_TOKEN")
    if (args.serve_lifecycle_authority or args.lifecycle_url) and not service_token:
        parser.error("Set SENTINEL_LIFECYCLE_SERVICE_TOKEN for distributed lifecycle checks")
    if args.lifecycle_url and (
        args.serve_lifecycle_authority or args.opa_url or args.issue_runtime_token
        or args.resume_recovery or args.kafka_consumer_config
    ):
        parser.error("Run authoritative policy, token issuance, and lifecycle recovery on the authority")
    try:
        remote_lifecycle = (
            RemoteLifecycleAuthority(args.lifecycle_url, service_token, ca_file=args.lifecycle_ca)
            if args.lifecycle_url else None
        )
    except (OSError, ValueError) as exc:
        parser.error(f"Invalid remote lifecycle configuration ({type(exc).__name__})")
    if args.approved_operation and not args.approval_config:
        parser.error("--approved-operation requires --approval-config")
    if args.start_workflow and not args.workflow_id:
        parser.error("--start-workflow requires --workflow-id")
    if args.resume_workflow and not args.workflow_decision:
        parser.error("--resume-workflow requires --workflow-decision")
    if args.issue_runtime_token and not args.runtime_token_out:
        parser.error("--issue-runtime-token requires --runtime-token-out")
    if args.batch_size <= 0 or args.max_wait_seconds <= 0:
        parser.error("--batch-size and --max-wait-seconds must be greater than zero")
    if not 0 <= args.port <= 65535:
        parser.error("--port must be between 0 and 65535")
    if args.host not in {"127.0.0.1", "localhost", "::1"}:
        logging.warning("Non-loopback bind requested. Add authentication/TLS before network exposure.")

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    if args.kafka_export_config:
        try:
            run_kafka_exporter(args.kafka_export_config, args.state_dir)
        except (OSError, TypeError, ValueError, KafkaUnavailable) as exc:
            parser.error(f"Kafka exporter failed ({type(exc).__name__})")
        except KeyboardInterrupt:
            logging.info("Shutdown requested")
        return 0

    if args.kafka_worker_config:
        try:
            run_kafka_worker(args.kafka_worker_config)
        except (OSError, ValueError, KafkaUnavailable) as exc:
            parser.error(f"Kafka worker failed to start ({type(exc).__name__})")
        except KeyboardInterrupt:
            logging.info("Shutdown requested")
        return 0

    args.state_dir.mkdir(parents=True, exist_ok=True)
    registry = AgentRegistry(database_path=args.state_dir / "agent-registry.sqlite3")
    audit = PersistentAuditTrail(args.state_dir / "audit-trail.sqlite3")
    server = None
    lifecycle_consumer = None
    interaction_store = None
    approval_engine = None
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
        credential_authority = None
        credential_key = os.getenv("SENTINEL_RUNTIME_CREDENTIAL_KEY")
        if credential_key:
            try:
                credential_authority = RuntimeCredentialAuthority(
                    registry, bytes.fromhex(credential_key)
                )
            except ValueError:
                parser.error("Invalid runtime credential key")
        if args.issue_runtime_token:
            if credential_authority is None:
                parser.error("Set SENTINEL_RUNTIME_CREDENTIAL_KEY before issuing tokens")
            try:
                token_path = args.runtime_token_out
                fd = os.open(token_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except OSError:
                parser.error("Cannot create runtime token file")
            try:
                with os.fdopen(fd, "w", encoding="ascii") as output:
                    token = credential_authority.issue(
                        args.issue_runtime_token, rotate=args.rotate_runtime_token
                    )
                    audit.record({
                        "event_type": "RUNTIME_CREDENTIAL_ISSUED",
                        "runtime_id": args.issue_runtime_token,
                        "rotated": args.rotate_runtime_token,
                    })
                    output.write(token + "\n")
            except (KeyError, OSError, PermissionError):
                token_path.unlink(missing_ok=True)
                parser.error("Runtime credential issuance failed")
            return 0
        if args.approval_config:
            try:
                approval_engine = load_approval_engine(args.approval_config, registry, args.state_dir)
            except (OSError, TypeError, ValueError):
                parser.error("Invalid approval configuration")
        runtime = AuditedLocalSentinelRuntime(
            registry,
            audit,
            batch_size=args.batch_size,
            max_wait_seconds=args.max_wait_seconds,
            interaction_store=interaction_store,
            approval_security_engine=approval_engine,
            policy_engine=OPAPolicyEngine(args.opa_url) if args.opa_url else None,
        )
        if remote_lifecycle is not None:
            runtime.pipeline.sentinel_edge.lifecycle_policy = remote_lifecycle.admit_edge
        if args.edge_rules:
            try:
                settings = json.loads(args.edge_rules.read_text(encoding="utf-8"))
                runtime.pipeline.sentinel_edge.admission_policy = EdgeAdmission(**settings)
            except (OSError, ValueError, TypeError):
                parser.error("Invalid Edge rule configuration")
        if args.start_workflow or args.resume_workflow:
            if runtime.agent_orchestrator is None:
                parser.error("Workflows require an encrypted interaction store")
            checkpoint = None
            try:
                key = bytes.fromhex(os.environ["SENTINEL_WORKFLOW_KEY"])
                checkpoint = CheckpointWorkflow(
                    runtime.agent_orchestrator, args.state_dir / "workflows.sqlite3", key, audit.record
                )
                if args.start_workflow:
                    with args.start_workflow.open("rb") as file:
                        message = file.read(65537).decode("utf-8")
                    result = checkpoint.start(args.workflow_id, message)
                else:
                    result = checkpoint.resume(
                        args.resume_workflow, args.workflow_decision == "allow"
                    )
                print(json.dumps(result, ensure_ascii=False))
            except ImportError:
                parser.error('Install the workflow extra with pip install -e ".[workflow]"')
            except (KeyError, ValueError, OSError):
                parser.error("Invalid workflow key, input or state")
            finally:
                if checkpoint is not None:
                    checkpoint.close()
            return 0
        if args.approved_operation:
            try:
                return run_operation_file(runtime, args.approved_operation)
            except (OSError, TypeError, ValueError):
                parser.error("Invalid approved-operation file")
        if args.kafka_consumer_config and not args.serve_lifecycle_authority:
            try:
                run_kafka_coordinator(runtime, args.kafka_consumer_config)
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
                (404, "not_found"),
                (403, "agent_credential_rejected"),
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

        tls_context = None
        if args.tls_cert or args.tls_key:
            if not args.tls_cert or not args.tls_key:
                parser.error("--tls-cert and --tls-key must be supplied together")
            tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls_context.minimum_version = ssl.TLSVersion.TLSv1_2
            tls_context.load_cert_chain(args.tls_cert, args.tls_key)
        try:
            poll_telemetry = None
            if args.kafka_consumer_config and args.serve_lifecycle_authority:
                lifecycle_consumer = KafkaEventConsumer(
                    **load_kafka_config(args.kafka_consumer_config)
                )

                def poll_telemetry() -> None:
                    lifecycle_consumer.stage_next(runtime.pipeline.event_stream, timeout=0.05)

            server = create_runtime_server(
                runtime,
                host=args.host,
                port=args.port,
                rejection_callback=audit_http_rejection,
                tls_context=tls_context,
                viewer_password=os.getenv("SENTINEL_VIEWER_PASSWORD"),
                operator_password=os.getenv("SENTINEL_OPERATOR_PASSWORD"),
                credential_authority=credential_authority,
                remote_lifecycle=remote_lifecycle,
                lifecycle_service_token=service_token if args.serve_lifecycle_authority else None,
                poll_telemetry=poll_telemetry,
            )
        except (OSError, ValueError, KafkaUnavailable) as exc:
            parser.error(str(exc))
        scheme = "https" if tls_context is not None else "http"
        logging.info(
            "Audited SentinelAgent runtime listening on %s://%s:%d",
            scheme,
            args.host,
            server.server_address[1],
        )
        logging.info(
            "Durable security audit database: %s",
            args.state_dir / "audit-trail.sqlite3",
        )
        logging.info(
            "Dashboard: %s://%s:%d/ | Submit edge events: POST /api/edge-requests",
            scheme,
            args.host,
            server.server_address[1],
        )
        server.serve_forever(poll_interval=0.1)

    except KeyboardInterrupt:
        logging.info("Shutdown requested")
    finally:
        if server is not None:
            server.server_close()
        if lifecycle_consumer is not None:
            lifecycle_consumer.close()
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
        if approval_engine is not None:
            approval_engine.close()
        audit.close()
        registry.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
