"""Adapt live SentinelAgent pipeline and registry state for the read-only dashboard.

Use this provider in the same process that owns the AnalysisPipeline and
AgentRegistry. A separate process cannot inspect their in-memory state.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable

from sentinelagent.dashboard import create_server
from sentinelagent.models import AgentStatus

AuditProvider = Callable[[], list[dict[str, Any]]]
RuntimeInfoProvider = Callable[[], dict[str, Any]]

_INTERACTION_AUDIT_TYPES = {
    "EDGE_AUTHORIZATION",
    "APPROVAL_VERIFICATION",
    "AGENT_INTERACTION",
    "ORCHESTRATION_TASK_INITIATED",
    "ORCHESTRATION_AGENT_SELECTED",
    "ORCHESTRATION_INGEST_COMPLETED",
    "ORCHESTRATION_INTERACTION_EXECUTED",
    "ORCHESTRATION_WORKFLOW_FINISHED",
}


def _json_safe(value: Any) -> Any:
    """Convert common SentinelAgent values to JSON-safe primitive values."""
    if hasattr(value, "to_dict") and callable(value.to_dict):
        return _json_safe(value.to_dict())
    if hasattr(value, "value") and isinstance(value.value, (str, int, float, bool)):
        return value.value
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return sorted((_json_safe(item) for item in value), key=str)
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def _status_value(status: Any) -> str:
    value = getattr(status, "value", status)
    return str(value)


class LiveDashboardSnapshotProvider:
    """Read current live state from the application's existing objects.

    ``audit_provider`` is optional because the current registry/pipeline do not
    expose a durable general-purpose audit log. When omitted, ``audit_trail``
    remains empty and ``audit_trail_configured`` is false rather than
    fabricating historical events.
    """

    def __init__(
        self,
        pipeline: Any,
        registry: Any | None = None,
        *,
        event_stream: Any | None = None,
        audit_provider: AuditProvider | None = None,
        coordination_store: Any | None = None,
        kafka_status_provider: Callable[[], dict[str, Any]] | None = None,
        runtime_info_provider: RuntimeInfoProvider | None = None,
    ) -> None:
        if not callable(getattr(pipeline, "snapshot", None)):
            raise TypeError("pipeline must provide snapshot()")
        if not callable(getattr(pipeline, "metrics_snapshot", None)):
            raise TypeError("pipeline must provide metrics_snapshot()")

        selected_registry = registry
        if selected_registry is None:
            selected_registry = getattr(pipeline, "registry", None)
        if selected_registry is None or not callable(
            getattr(selected_registry, "all_agents", None)
        ):
            raise TypeError("registry must provide all_agents()")

        pipeline_registry = getattr(pipeline, "registry", None)
        if pipeline_registry is not None and pipeline_registry is not selected_registry:
            raise ValueError(
                "Pass the same AgentRegistry instance used by AnalysisPipeline"
            )

        self.pipeline = pipeline
        self.registry = selected_registry
        self.event_stream = (
            event_stream
            if event_stream is not None
            else getattr(pipeline, "event_stream", None)
        )
        self.audit_provider = audit_provider
        self.coordination_store = coordination_store
        self.kafka_status_provider = kafka_status_provider
        self.runtime_info_provider = runtime_info_provider

    def __call__(self) -> dict[str, Any]:
        """Return a current dashboard snapshot; do not mutate pipeline state."""
        captured_at = datetime.now(timezone.utc).isoformat()
        pipeline_state = self.pipeline.snapshot()
        if not isinstance(pipeline_state, dict):
            raise TypeError("pipeline.snapshot() must return a dictionary")

        agents = []
        for agent in self.registry.all_agents():
            status = _status_value(agent.status)
            # Explicit allowlist: credentials references and other secrets are
            # intentionally excluded from dashboard responses.
            agents.append({
                "logical_agent_id": agent.logical_agent_id,
                "runtime_agent_id": agent.runtime_agent_id,
                "role": agent.role,
                "version": agent.version,
                "status": status,
                "permissions": sorted(agent.permissions),
                "allowed_targets": sorted(agent.allowed_targets),
                "created_at": agent.created_at,
                "activated_at": agent.activated_at,
                "quarantined_at": agent.quarantined_at,
                "replacement_for": agent.replacement_for,
                "replaced_by": agent.replaced_by,
            })

        risk_assessments = _json_safe(
            pipeline_state.get("runtime_risk_assessments", {})
        )
        policy_decisions = _json_safe(
            pipeline_state.get("policy_decisions_json", {})
        )
        agent_by_runtime = {
            agent["runtime_agent_id"]: agent for agent in agents
        }

        suspicious_activity = []
        for runtime_id, assessment in risk_assessments.items():
            if not isinstance(assessment, dict):
                continue
            score = assessment.get("risk_score", 0)
            level = str(assessment.get("risk_level", "LOW"))
            reasons = assessment.get("reasons", [])
            current_agent = agent_by_runtime.get(runtime_id, {})
            if (
                (isinstance(score, (int, float)) and score > 0)
                or level.upper() not in {"LOW", "NORMAL", "NONE"}
                or current_agent.get("status") in {
                    AgentStatus.SUSPICIOUS.value,
                    AgentStatus.QUARANTINED.value,
                }
            ):
                suspicious_activity.append({
                    "runtime_agent_id": runtime_id,
                    "risk_score": score,
                    "risk_level": level,
                    "reasons": reasons,
                    "agent_status": current_agent.get("status"),
                })

        # These are current-state summaries, not an immutable event history.
        quarantined_agents = [
            {
                "runtime_agent_id": agent["runtime_agent_id"],
                "logical_agent_id": agent["logical_agent_id"],
                "status": agent["status"],
                "quarantined_at": agent["quarantined_at"],
            }
            for agent in agents
            if agent["status"] == AgentStatus.QUARANTINED.value
        ]
        replacement_relations = [
            {
                "runtime_agent_id": agent["runtime_agent_id"],
                "logical_agent_id": agent["logical_agent_id"],
                "replacement_for": agent["replacement_for"],
                "replaced_by": agent["replaced_by"],
                "status": agent["status"],
            }
            for agent in agents
            if agent["replacement_for"] or agent["replaced_by"]
        ]

        # Policy decisions represent the latest decision derived from the
        # current cumulative evidence. The pipeline does not retain a durable
        # history of all decisions, so label each item accordingly.
        security_events = []
        if isinstance(policy_decisions, dict):
            for runtime_id, decision in policy_decisions.items():
                if not isinstance(decision, dict):
                    continue
                security_events.append({
                    "event_type": "CURRENT_POLICY_DECISION",
                    "captured_at": captured_at,
                    "runtime_agent_id": runtime_id,
                    **decision,
                })

        audit_trail: list[dict[str, Any]] = []
        if self.audit_provider is not None:
            supplied_audit = self.audit_provider()
            if not isinstance(supplied_audit, list) or any(
                not isinstance(item, dict) for item in supplied_audit
            ):
                raise TypeError("audit_provider must return a list of dictionaries")
            audit_trail = _json_safe(supplied_audit)

        runtime_info: dict[str, Any] = {}
        if callable(self.runtime_info_provider):
            supplied_info = self.runtime_info_provider()
            if isinstance(supplied_info, dict):
                runtime_info = _json_safe(supplied_info)

        collusion = _json_safe(pipeline_state.get("collusion_assessment", {}))
        risk_5d = _json_safe(pipeline_state.get("risk_assessments", {}))
        collusion_alerts: list[dict[str, Any]] = []
        if isinstance(collusion, dict) and collusion.get("state") in {"HIGH_RISK", "COLLUSION"}:
            collusion_alerts.append({"source": "collusion_assessor", **collusion})
        if isinstance(risk_5d, dict):
            for agent_id, assessment in risk_5d.items():
                if isinstance(assessment, dict) and assessment.get("classification") == "COLLUSIVE":
                    collusion_alerts.append({"source": "risk_engine", **assessment})

        worker_health: dict[str, Any] = {"configured": False, "workers": []}
        worker_pending = 0
        worker_leased = 0
        worker_completed = 0
        if self.coordination_store is not None:
            q_counts = _json_safe(self.coordination_store.queue_counts())
            if isinstance(q_counts, dict):
                worker_pending = int(q_counts.get("pending", 0) or 0)
                worker_leased = int(q_counts.get("leased", 0) or 0)
                worker_completed = int(q_counts.get("completed", 0) or 0)
            recent_batches: list[dict[str, Any]] = []
            loader = getattr(self.coordination_store, "load_applied_coordinator_batches", None)
            if callable(loader):
                raw_batches = loader()
                if isinstance(raw_batches, list):
                    for batch in reversed(raw_batches[-20:]):
                        if isinstance(batch, dict):
                            analysis = batch.get("analysis_result") or {}
                            recent_batches.append({
                                "batch_id": batch.get("batch_id"),
                                "worker_id": batch.get("worker_id"),
                                "edge_id": batch.get("edge_id"),
                                "event_count": (
                                    len(analysis.get("event_ids") or [])
                                    if isinstance(analysis, dict)
                                    else 0
                                ),
                                "processed_at": batch.get("processed_at"),
                                "processing_duration_seconds": (
                                    analysis.get("processing_duration_seconds")
                                    if isinstance(analysis, dict)
                                    else None
                                ),
                            })
            worker_health = {
                "configured": True,
                "workers": _json_safe(self.coordination_store.list_workers()),
                "queue_counts": q_counts,
                "recent_batches": recent_batches,
            }

        queue_state: dict[str, Any] = {"available": False}
        size_method = getattr(self.event_stream, "size", None)
        if callable(size_method):
            local_pending = int(size_method())
            if self.coordination_store is not None:
                queue_state = {
                    "available": True,
                    "pending_events": local_pending + worker_pending,
                    "local_pending_events": local_pending,
                    "worker_pending_events": worker_pending,
                    "worker_leased_events": worker_leased,
                    "worker_completed_events": worker_completed,
                }
            else:
                queue_state = {
                    "available": True,
                    "pending_events": local_pending,
                }
        elif self.coordination_store is not None:
            queue_state = {
                "available": True,
                "pending_events": worker_pending,
                "local_pending_events": 0,
                "worker_pending_events": worker_pending,
                "worker_leased_events": worker_leased,
                "worker_completed_events": worker_completed,
            }

        kafka_status: dict[str, Any] = {"configured": False}
        if self.kafka_status_provider is not None:
            kafka_status = _json_safe(self.kafka_status_provider())
        if isinstance(kafka_status, dict) and "quarantined_messages" not in kafka_status:
            q_list_fn = getattr(self.event_stream, "list_quarantined_kafka_messages", None)
            if callable(q_list_fn):
                kafka_status["quarantined_messages"] = _json_safe(q_list_fn(limit=20))

        recovery_state = _json_safe(pipeline_state.get("recovery_results", {}))
        graph_backend_status = _json_safe(
            pipeline_state.get(
                "graph_backend_status",
                getattr(self.pipeline, "_latest_graph_backend_status", {}),
            )
        )
        policy_engine = getattr(self.pipeline, "policy_engine", None)
        opa_config = getattr(policy_engine, "config", None)
        opa_audit_evals = sum(
            1 for ev in audit_trail if ev.get("event_type") == "OPA_POLICY_EVALUATION"
        )
        opa_audit_failures = sum(
            1 for ev in audit_trail if ev.get("event_type") == "OPA_EVALUATION_FAILED"
        )
        opa_status = {
            "configured": policy_engine is not None,
            "mode": "opa" if opa_config is not None else ("local" if policy_engine is not None else "unconfigured"),
            "endpoint": getattr(opa_config, "endpoint", None) if opa_config is not None else None,
            "fail_closed": getattr(opa_config, "fail_closed", None) if opa_config is not None else None,
            "allow_on_error": getattr(opa_config, "allow_on_error", None) if opa_config is not None else None,
            "evaluations_audited": opa_audit_evals,
            "failures_audited": opa_audit_failures,
        }

        analysis_engine = getattr(self.pipeline, "analysis_engine", None)
        det_engine = getattr(analysis_engine, "detection_engine", None)
        risk_engine = getattr(self.pipeline, "risk_engine", None)
        risk_cfg = getattr(risk_engine, "config", None)
        detection_config = {
            "batch_size": getattr(self.pipeline, "batch_size", None),
            "max_wait_seconds": getattr(self.pipeline, "max_wait_seconds", None),
            "detection_thresholds": _json_safe(getattr(det_engine, "__dict__", {})) if det_engine is not None else {},
            "risk_thresholds": _json_safe(getattr(risk_cfg, "__dict__", {})) if risk_cfg is not None else {},
        }
        # Strip non-numeric internal attributes if any
        for section in ("detection_thresholds", "risk_thresholds"):
            if isinstance(detection_config[section], dict):
                detection_config[section] = {
                    k: v
                    for k, v in detection_config[section].items()
                    if isinstance(v, (int, float, bool, str, dict)) and not k.startswith("_")
                }

        alerts: list[dict[str, Any]] = []
        if isinstance(risk_5d, dict):
            for agent_id, assessment in risk_5d.items():
                if not isinstance(assessment, dict):
                    continue
                classification = str(assessment.get("classification", "NORMAL")).upper()
                score = assessment.get("overall_score", 0.0)
                if classification != "NORMAL" or (isinstance(score, (int, float)) and score >= 0.4):
                    alerts.append({
                        "id": f"risk-{agent_id}",
                        "severity": "HIGH" if classification == "COLLUSIVE" else "MEDIUM",
                        "category": "RISK_CLASSIFICATION",
                        "title": f"{classification} behavior detected for {agent_id}",
                        "runtime_agent_id": agent_id,
                        "score": score,
                        "status": assessment.get("classification"),
                        "reasons": assessment.get("recommended_actions", []),
                        "timestamp": assessment.get("evaluated_at") or captured_at,
                        "source": "risk_engine",
                    })
        if isinstance(policy_decisions, dict):
            for agent_id, decision in policy_decisions.items():
                if not isinstance(decision, dict):
                    continue
                action = str(decision.get("action", "ALLOW")).upper()
                if action != "ALLOW" or decision.get("requires_human_review"):
                    alerts.append({
                        "id": f"policy-{agent_id}",
                        "severity": "CRITICAL" if action in {"QUARANTINE", "REPLACE"} else "HIGH",
                        "category": "POLICY_ENFORCEMENT",
                        "title": f"Policy action {action} for {agent_id}",
                        "runtime_agent_id": agent_id,
                        "score": None,
                        "status": action,
                        "reasons": decision.get("reasons", []),
                        "timestamp": captured_at,
                        "source": "policy_engine",
                    })
        for item in audit_trail:
            ev_type = str(item.get("event_type", ""))
            if ev_type in {
                "OPA_EVALUATION_FAILED",
                "KAFKA_MESSAGE_QUARANTINED",
                "HTTP_REQUEST_REJECTED",
                "QUARANTINE_ENFORCED",
                "AGENT_REPLACEMENT",
                "EDGE_REQUEST_DENIED",
            }:
                alerts.append({
                    "id": f"audit-{item.get('seq', len(alerts))}",
                    "severity": "HIGH" if ev_type in {"OPA_EVALUATION_FAILED", "QUARANTINE_ENFORCED", "AGENT_REPLACEMENT"} else "MEDIUM",
                    "category": ev_type,
                    "title": f"{ev_type} ({item.get('error_code') or item.get('reason') or item.get('category') or 'recorded'})",
                    "runtime_agent_id": item.get("runtime_agent_id") or item.get("source_runtime_id"),
                    "score": None,
                    "status": item.get("decision") or item.get("error_code") or ev_type,
                    "reasons": [item.get("reason")] if item.get("reason") else [],
                    "timestamp": item.get("captured_at") or item.get("recorded_at") or captured_at,
                    "source": "audit_trail",
                })

        recent_interactions = [
            ev
            for ev in audit_trail
            if str(ev.get("event_type", "")) in _INTERACTION_AUDIT_TYPES
        ][:100]

        coordinator_status = {
            "coordinator_id": runtime_info.get("coordinator_id"),
            "orchestrator_backend": runtime_info.get("orchestrator_backend"),
            "dispatch_to_workers": bool(runtime_info.get("dispatch_to_workers", False)),
            "batches_processed": pipeline_state.get("batches_processed", 0),
            "hydrated_batches": runtime_info.get("hydrated_batches", 0),
        }

        system_health = {
            "orchestrator_backend": runtime_info.get("orchestrator_backend"),
            "encryption_enabled": bool(runtime_info.get("encryption_enabled", False)),
            "encryption_key_id": runtime_info.get("encryption_key_id"),
            "auth_enabled": bool(runtime_info.get("auth_enabled", False)),
            "admin_token_configured": bool(runtime_info.get("admin_token_configured", False)),
            "audit_trail_configured": self.audit_provider is not None,
            "opa_configured": opa_status["configured"],
            "falkordb_configured": bool(
                isinstance(graph_backend_status, dict)
                and (graph_backend_status.get("enabled") or graph_backend_status.get("healthy"))
            ),
            "kafka_configured": bool(isinstance(kafka_status, dict) and kafka_status.get("configured")),
            "coordination_configured": self.coordination_store is not None,
        }

        active_agents = [
            agent for agent in agents if agent["status"] == AgentStatus.ACTIVE.value
        ]
        return {
            "status": "ok",
            "captured_at": captured_at,
            "metrics": _json_safe(self.pipeline.metrics_snapshot()),
            "agent_status": agents,
            "registered_agents": [agent["runtime_agent_id"] for agent in agents],
            "active_agents": active_agents,
            "quarantined_agents": quarantined_agents,
            "risk_state": {
                "runtime_risk_assessments": risk_assessments,
                "collusion_assessment": collusion,
                "risk_assessments": risk_5d,
            },
            "collusion_alerts": collusion_alerts,
            "policy_decisions": policy_decisions,
            "suspicious_activity": suspicious_activity,
            "security_events": security_events,
            "alerts": alerts,
            "recent_interactions": recent_interactions,
            "interaction_relationships": _json_safe(
                pipeline_state.get("runtime_target_interactions", {})
            ),
            "quarantine_events": quarantined_agents,
            "replacement_events": replacement_relations,
            "recovery_state": recovery_state,
            "recovery_history": list(recovery_state.values()) if isinstance(recovery_state, dict) else [],
            "worker_health": worker_health,
            "coordinator_status": coordinator_status,
            "opa_status": opa_status,
            "detection_config": detection_config,
            "system_health": system_health,
            "kafka_status": kafka_status,
            "graph_backend_status": graph_backend_status,
            "audit_trail": audit_trail,
            "audit_trail_configured": self.audit_provider is not None,
            "event_queue": queue_state,
            "batches_processed": pipeline_state.get("batches_processed", 0),
        }


def create_live_dashboard_server(
    pipeline: Any,
    registry: Any | None = None,
    *,
    event_stream: Any | None = None,
    audit_provider: AuditProvider | None = None,
    host: str = "127.0.0.1",
    port: int = 8765,
):
    """Create an HTTP server that reads the supplied live objects."""
    provider = LiveDashboardSnapshotProvider(
        pipeline,
        registry,
        event_stream=event_stream,
        audit_provider=audit_provider,
    )
    return create_server(provider, host=host, port=port)
