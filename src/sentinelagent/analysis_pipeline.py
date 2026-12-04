import logging
from pathlib import Path
from typing import Any

from sentinelagent.analysis import AnalysisEngine
from sentinelagent.batch_worker import BatchWorker
from sentinelagent.collusion import CollusionAssessor
from sentinelagent.cross_batch import CrossBatchAnalyzer
from sentinelagent.detection_engine import DetectionConfig
from sentinelagent.edge import SentinelEdge
from sentinelagent.event_stream import EventStream
from sentinelagent.falkordb_graph import FalkorDBInteractionGraph
from sentinelagent.metrics import Metrics
from sentinelagent.micro_batch import MicroBatchProcessor
from sentinelagent.models import EdgeRequest, EdgeResult
from sentinelagent.policy import PolicyEngine
from sentinelagent.policy_enforcer import PolicyEnforcer
from sentinelagent.recovery import PipelineRecoveryManager
from sentinelagent.registry import AgentRegistry
from sentinelagent.risk_engine import RiskConfig


logger = logging.getLogger(__name__)


class AnalysisPipeline:
    """Connect analysis, cross-batch evidence, policy, enforcement, and recovery."""

    def __init__(
        self,
        registry: AgentRegistry | None = None,
        *,
        event_stream: Any | None = None,
        batch_size: int = 100,
        max_wait_seconds: float = 1.0,
        recovery_database_path: str | Path | None = None,
        edge_replay_database_path: str | Path | None = None,
        edge_sender_auth_secret: bytes | None = None,
        falkordb_graph: FalkorDBInteractionGraph | None = None,
        detection_config: DetectionConfig | None = None,
        risk_config: RiskConfig | None = None,
        policy_engine: Any | None = None,
    ) -> None:
        self.analysis_engine = AnalysisEngine(
            detection_config=detection_config,
            risk_config=risk_config,
            falkordb_graph=falkordb_graph,
        )
        self.cross_batch_analyzer = CrossBatchAnalyzer()
        self.policy_engine = policy_engine if policy_engine is not None else PolicyEngine()
        self.registry = registry
        self.metrics = Metrics()
        self.policy_enforcer = (
            PolicyEnforcer(registry) if registry is not None else None
        )
        self.recovery_manager = (
            PipelineRecoveryManager(
                registry, database_path=recovery_database_path
            )
            if registry is not None
            else None
        )
        self.batch_worker = BatchWorker(
            batch_handler=self._handle_batch,
            on_duration=self.metrics.record_batch_duration,
        )
        self.event_stream = (
            event_stream if event_stream is not None else EventStream()
        )
        self.sentinel_edge = (
            SentinelEdge(
                registry=registry,
                event_sink=self.event_stream.publish,
                replay_database_path=edge_replay_database_path,
                sender_auth_secret=edge_sender_auth_secret,
            )
            if registry is not None
            else None
        )
        self._last_ingested_result: dict[str, Any] | None = None
        self._latest_risk_assessments: dict[str, Any] = {}
        self._latest_policy_decisions: dict[str, Any] = {}
        self._latest_policy_decisions_batch_count: int = -1
        self._latest_graph_backend_status: dict[str, Any] = {}
        self.micro_batch_processor = MicroBatchProcessor(
            event_stream=self.event_stream,
            batch_size=batch_size,
            batch_handler=self._process_ingested_batch,
            batch_handler_with_id=self._process_ingested_batch_with_id,
            max_wait_seconds=max_wait_seconds,
            on_retry=self.metrics.record_retried,
        )

    def handle_edge_request(self, request: EdgeRequest) -> EdgeResult:
        """Authorize an inter-agent request and queue its security event."""
        if self.sentinel_edge is None:
            raise RuntimeError(
                "An AgentRegistry is required to enable edge request handling"
            )
        return self.sentinel_edge.handle(request)

    def process_pending_events(self) -> dict[str, Any] | None:
        """Process one queued micro-batch when a batching condition is met."""
        self._last_ingested_result = None
        batch = self.micro_batch_processor.process_once()
        if not batch:
            return None
        return self._last_ingested_result

    def _process_ingested_batch(self, batch: list[Any]) -> None:
        self._last_ingested_result = self.process(batch)

    def _process_ingested_batch_with_id(
        self,
        batch: list[Any],
        batch_id: str,
    ) -> dict[str, Any]:
        self._last_ingested_result = self.process(
            batch,
            batch_id=batch_id,
        )
        return self._last_ingested_result

    def _coordinate_analysis(
        self,
        analysis_result: dict[str, Any],
        *,
        batch_id: str | None = None,
    ) -> dict[str, Any]:
        """Accumulate cross-batch evidence, evaluate policy, enforce, and recover."""
        self.cross_batch_analyzer.process_batch(
            analysis_result,
            batch_id=batch_id,
        )
        if isinstance(analysis_result.get("risk_assessments"), dict):
            self._latest_risk_assessments.update(analysis_result["risk_assessments"])
        if isinstance(analysis_result.get("graph_backend_status"), dict):
            self._latest_graph_backend_status = dict(analysis_result["graph_backend_status"])

        cross_batch_snapshot = self.cross_batch_analyzer.snapshot()
        cross_batch_risk_assessments = cross_batch_snapshot.get(
            "runtime_risk_assessments", {}
        )
        for evidence_key in (
            "response_event_count",
            "approval_behavior",
            "approval_coordination_assessment",
        ):
            if evidence_key in cross_batch_snapshot:
                analysis_result[evidence_key] = cross_batch_snapshot[evidence_key]
        analysis_result["cross_batch_risk_assessments"] = (
            cross_batch_risk_assessments
        )
        policy_analysis_result = dict(analysis_result)
        policy_analysis_result["runtime_risk_assessments"] = (
            cross_batch_risk_assessments
        )
        policy_decisions = self.policy_engine.evaluate_analysis(
            policy_analysis_result
        )
        self._latest_policy_decisions = dict(policy_decisions)
        self._latest_policy_decisions_batch_count = int(
            cross_batch_snapshot.get("batches_processed", 0)
        )

        for runtime_agent_id, decision in policy_decisions.items():
            logger.info(
                (
                    "sentinel_policy_decision batch_id=%r "
                    "runtime_agent_id=%r risk_score=%d risk_level=%s "
                    "action=%s reasons=%r"
                ),
                batch_id,
                runtime_agent_id,
                decision.risk_score,
                decision.risk_level,
                decision.action.value,
                decision.reasons,
            )

        analysis_result["policy_decisions"] = policy_decisions
        analysis_result["policy_decisions_json"] = {
            runtime_id: decision.to_dict()
            for runtime_id, decision in policy_decisions.items()
        }

        if self.policy_enforcer is not None:
            analysis_result["enforced_actions"] = (
                self.policy_enforcer.enforce(policy_decisions)
            )
            analysis_result["replacement_runtime_ids"] = dict(
                self.policy_enforcer.replacement_runtime_ids
            )

            for runtime_agent_id, action in analysis_result[
                "enforced_actions"
            ].items():
                enforcement_status = {
                    "SKIPPED_UNKNOWN_RUNTIME": "skipped_unknown_runtime",
                    "ALREADY_QUARANTINED": "already_quarantined",
                }.get(action, "applied")
                log_method = (
                    logger.warning
                    if action == "SKIPPED_UNKNOWN_RUNTIME"
                    else logger.info
                )
                log_method(
                    (
                        "sentinel_policy_enforcement batch_id=%r "
                        "runtime_agent_id=%r action=%s status=%s "
                        "replacement_runtime_id=%r"
                    ),
                    batch_id,
                    runtime_agent_id,
                    action,
                    enforcement_status,
                    analysis_result["replacement_runtime_ids"].get(
                        runtime_agent_id
                    ),
                )

            recovery_results: dict[str, dict[str, object]] = {}

            if self.recovery_manager is not None:
                for (
                    old_runtime_id,
                    replacement_runtime_id,
                ) in self.policy_enforcer.replacement_runtime_ids.items():
                    recovery_record = self.recovery_manager.recover(
                        old_runtime_id=old_runtime_id,
                        replacement_runtime_id=replacement_runtime_id,
                    )

                    recovery_results[old_runtime_id] = (
                        recovery_record.to_dict()
                    )

                    if recovery_record.attempt > 1:
                        self.metrics.record_retried()

                    if recovery_record.state.value == "FAILED":
                        self.metrics.record_failed()

            analysis_result["recovery_results"] = recovery_results
        else:
            analysis_result["replacement_runtime_ids"] = {}
            analysis_result["recovery_results"] = {}

        return analysis_result

    def _handle_batch(
        self,
        batch: list[Any],
        batch_id: str | None = None,
    ) -> dict[str, Any]:
        """Analyze a batch, accumulate evidence, evaluate policy, and recover replacements."""
        analysis_result = self.analysis_engine.analyze(batch)
        return self._coordinate_analysis(analysis_result, batch_id=batch_id)

    def apply_worker_analysis_result(
        self,
        analysis_result: dict[str, Any],
        *,
        batch_id: str,
    ) -> dict[str, Any]:
        """Apply a distributed worker's batch analysis through policy, enforcement, and recovery."""
        if not isinstance(analysis_result, dict):
            raise ValueError("analysis_result must be a dictionary")
        result = self._coordinate_analysis(dict(analysis_result), batch_id=batch_id)
        event_count = int(
            result.get("event_count")
            if isinstance(result.get("event_count"), int)
            else len(result.get("event_ids", []))
        )
        if event_count > 0:
            self.metrics.record_processed(event_count)
        enforced_actions = result.get("enforced_actions", {})
        if isinstance(enforced_actions, dict):
            quarantined_count = sum(
                1 for action in enforced_actions.values() if action == "QUARANTINE"
            )
            if quarantined_count:
                self.metrics.record_quarantined(quarantined_count)
        self._last_ingested_result = result
        return result

    def process(
        self,
        batch: list[Any],
        batch_id: str | None = None,
    ) -> dict[str, Any]:
        """Process one batch through analysis, policy, enforcement, and recovery."""
        try:
            result = self.batch_worker.process(
                batch,
                batch_id=batch_id,
            )
        except Exception as exc:
            self.metrics.record_failed()
            logger.error(
                "sentinel_pipeline_batch_failed batch_id=%r event_count=%d error_type=%s",
                batch_id,
                len(batch),
                type(exc).__name__,
            )
            raise

        self.metrics.record_processed(len(batch))

        enforced_actions = result.get("enforced_actions", {})
        if isinstance(enforced_actions, dict):
            quarantined_count = sum(
                1
                for action in enforced_actions.values()
                if action == "QUARANTINE"
            )
            if quarantined_count:
                self.metrics.record_quarantined(quarantined_count)

        return result

    def snapshot(self) -> dict[str, Any]:
        """Return accumulated evidence and policy decisions without side effects."""
        snapshot = self.cross_batch_analyzer.snapshot()
        snapshot["collusion_assessment"] = CollusionAssessor().assess(
            snapshot.get("runtime_target_interactions", {})
        )
        snapshot["risk_assessments"] = dict(self._latest_risk_assessments)

        batches_processed = int(snapshot.get("batches_processed", 0))
        if (
            self._latest_policy_decisions
            and self._latest_policy_decisions_batch_count == batches_processed
        ):
            policy_decisions = dict(self._latest_policy_decisions)
        else:
            policy_decisions = self.policy_engine.evaluate(
                snapshot.get("runtime_risk_assessments", {})
            )
        snapshot["policy_decisions"] = policy_decisions
        snapshot["policy_decisions_json"] = {
            runtime_id: decision.to_dict()
            for runtime_id, decision in policy_decisions.items()
        }

        if self.recovery_manager is not None:
            snapshot["recovery_results"] = (
                self.recovery_manager.snapshot_json()
            )
        else:
            snapshot["recovery_results"] = {}

        return snapshot

    def metrics_snapshot(self) -> dict[str, int | float | None]:
        """Return a snapshot of pipeline processing metrics."""
        return self.metrics.snapshot().to_dict()
