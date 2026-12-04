from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from time import perf_counter
from typing import Any

from sentinelagent.analysis_pipeline import AnalysisPipeline
from sentinelagent.experiments.agent_factory import create_agent_registry
from sentinelagent.experiments.scenarios import ScenarioId
from sentinelagent.experiments.workload import generate_workload
from sentinelagent.registry import AgentRegistry


@dataclass
class ExperimentRunResult:
    """Measured outcomes from one isolated scenario execution."""

    scenario_id: str
    seed: int
    agent_count: int
    generated_requests: int
    edge_allowed: int
    edge_denied: int
    edge_decisions: dict[str, int]
    edge_denial_reasons: dict[str, int]
    edge_request_records: list[dict[str, Any]]
    processed_events: int
    processing_batches: int
    processing_seconds: float
    events_per_second: float
    detected_runtime_count: int
    detection_metrics: dict[str, int | float | None]
    enforcement_outcomes: dict[str, int]
    recovery_outcomes: dict[str, int]
    pipeline_metrics: dict[str, int | float | None]
    final_queue_size: int
    batch_results: list[dict[str, Any]]
    detection_latency_seconds: float | None = None
    processing_latency_p50_ms: float | None = None
    processing_latency_p95_ms: float | None = None
    quarantine_recovery_seconds: float | None = None
    worker_utilization: float | None = None
    risk_classifications: dict[str, int] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _detection_metrics(
    request_records: list[dict[str, Any]], detected: set[str]
) -> dict[str, int | float | None]:
    """Compare runtime-level alerts against fixture ground truth."""
    observed = {record["source_runtime_id"] for record in request_records}
    positive = {
        record["source_runtime_id"]
        for record in request_records
        if record["ground_truth_malicious"]
    }
    alerts = observed & detected
    tp = len(positive & alerts)
    fp = len(alerts - positive)
    fn = len(positive - alerts)
    tn = len(observed - positive - alerts)
    return {
        "true_positive": tp,
        "false_positive": fp,
        "false_negative": fn,
        "true_negative": tn,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
        "f1": 2 * tp / (2 * tp + fp + fn) if tp + fp + fn else None,
        "false_positive_rate": fp / (fp + tn) if fp + tn else None,
    }


def run_scenario(
    scenario_id: ScenarioId | str,
    *,
    agent_count: int = 5,
    event_count: int = 20,
    seed: int = 42,
    batch_size: int = 10,
    max_wait_seconds: float = 1.0,
) -> ExperimentRunResult:
    """Run one scenario with an isolated registry and analysis pipeline."""
    if not 5 <= agent_count <= 10:
        raise ValueError("agent_count must be between 5 and 10")

    if event_count < 1:
        raise ValueError("event_count must be positive")

    if batch_size < 1:
        raise ValueError("batch_size must be positive")

    if max_wait_seconds <= 0:
        raise ValueError("max_wait_seconds must be positive")

    registry: AgentRegistry = create_agent_registry(
        agent_count=agent_count,
        seed=seed,
    )

    pipeline = AnalysisPipeline(
        registry=registry,
        batch_size=batch_size,
        max_wait_seconds=max_wait_seconds,
    )

    workload = generate_workload(
        registry,
        scenario_id,
        event_count=event_count,
        seed=seed,
        start_time=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )

    edge_allowed = 0
    edge_denied = 0
    edge_decisions: dict[str, int] = {}
    edge_denial_reasons: dict[str, int] = {}
    edge_request_records: list[dict[str, Any]] = []
    batch_results: list[dict[str, Any]] = []
    processed_events = 0

    started = perf_counter()

    try:
        for item in workload:
            edge_result = pipeline.handle_edge_request(item.request)

            decision = edge_result.decision.value
            reason = edge_result.reason
            edge_decisions[decision] = (
                edge_decisions.get(decision, 0) + 1
            )
            if decision == "ALLOW":
                edge_allowed += 1
            else:
                edge_denied += 1
                edge_denial_reasons[reason] = (
                    edge_denial_reasons.get(reason, 0) + 1
                )
            edge_request_records.append(
                {
                    "request_id": item.request.request_id,
                    "scenario_id": item.scenario_id,
                    "source_runtime_id": item.request.source_runtime_id,
                    "target_runtime_id": item.request.target_runtime_id,
                    "timestamp": item.request.timestamp,
                    "decision": decision,
                    "reason": reason,
                    "expected_decision": item.expected_edge_decision,
                    "ground_truth_malicious": item.ground_truth_malicious,
                }
            )

            # The pipeline may process a batch as soon as its
            # configured size is reached.
            result = pipeline.process_pending_events()
            if result is not None:
                batch_results.append(result)
                processed_events += len(result.get("event_ids", []))

        # Drain any remaining events deterministically. We advance
        # the stream clock through the processor's injectable clock.
        processor = pipeline.micro_batch_processor
        current_clock = processor.clock
        base_time = current_clock()

        for attempt in range(1000):
            if pipeline.event_stream.size() == 0:
                break

            # The stream and processor share this clock. Advancing
            # beyond max_wait_seconds makes the remaining batch ready.
            processor.clock = lambda: (
                base_time + max_wait_seconds + attempt + 1
            )

            result = pipeline.process_pending_events()
            if result is not None:
                batch_results.append(result)
                processed_events += len(result.get("event_ids", []))
        else:
            raise RuntimeError("Unable to drain the experiment event stream")

        elapsed = perf_counter() - started

        metrics = pipeline.metrics_snapshot()
        final_snapshot = pipeline.snapshot()

        enforcement_outcomes: dict[str, int] = {}
        recovery_outcomes: dict[str, int] = {}
        risk_classifications: dict[str, int] = {"NORMAL": 0, "SUSPICIOUS": 0, "COLLUSIVE": 0}
        detected_runtimes: set[str] = set()
        batch_durations: list[float] = []
        detection_latency_seconds: float | None = None
        quarantine_recovery_seconds: float | None = None

        for batch_index, batch_result in enumerate(batch_results):
            batch_elapsed = float(
                batch_result.get("processing_duration_seconds")
                or (elapsed / max(1, len(batch_results)))
            )
            batch_durations.append(batch_elapsed)

            assessments = batch_result.get(
                "cross_batch_risk_assessments", {}
            )
            if isinstance(assessments, dict):
                for runtime_id, assessment in assessments.items():
                    if isinstance(assessment, dict):
                        risk_level = assessment.get("risk_level")
                        if risk_level in ("MEDIUM", "HIGH"):
                            detected_runtimes.add(runtime_id)
                            if detection_latency_seconds is None:
                                detection_latency_seconds = (batch_index + 1) * batch_elapsed

            risk_5d = batch_result.get("risk_assessments", {})
            if isinstance(risk_5d, dict):
                for runtime_id, assessment in risk_5d.items():
                    if isinstance(assessment, dict):
                        cls_label = str(assessment.get("classification", "NORMAL"))
                        if cls_label in risk_classifications:
                            risk_classifications[cls_label] += 1
                        if cls_label in ("SUSPICIOUS", "COLLUSIVE"):
                            detected_runtimes.add(runtime_id)
                            if detection_latency_seconds is None:
                                detection_latency_seconds = (batch_index + 1) * batch_elapsed

            actions = batch_result.get("enforced_actions", {})
            if isinstance(actions, dict):
                for action in actions.values():
                    key = str(action)
                    enforcement_outcomes[key] = (
                        enforcement_outcomes.get(key, 0) + 1
                    )

            recoveries = batch_result.get("recovery_results", {})
            if isinstance(recoveries, dict):
                for recovery in recoveries.values():
                    if isinstance(recovery, dict):
                        state = str(recovery.get("state", "UNKNOWN"))
                        recovery_outcomes[state] = (
                            recovery_outcomes.get(state, 0) + 1
                        )
                        if state == "RECOVERED" and quarantine_recovery_seconds is None:
                            quarantine_recovery_seconds = (batch_index + 1) * batch_elapsed

        # Include registry-level recovery state from the final snapshot.
        if not recovery_outcomes:
            recoveries = final_snapshot.get("recovery_results", {})
            if isinstance(recoveries, dict):
                for recovery in recoveries.values():
                    if isinstance(recovery, dict):
                        state = str(recovery.get("state", "UNKNOWN"))
                        recovery_outcomes[state] = (
                            recovery_outcomes.get(state, 0) + 1
                        )

        sorted_durations = sorted(batch_durations)
        p50_ms = (
            sorted_durations[len(sorted_durations) // 2] * 1000.0
            if sorted_durations
            else None
        )
        p95_idx = min(len(sorted_durations) - 1, int(len(sorted_durations) * 0.95))
        p95_ms = sorted_durations[p95_idx] * 1000.0 if sorted_durations else None
        last_dur = metrics.get("last_batch_duration_seconds")
        worker_util = (
            min(1.0, (float(last_dur) * len(batch_results)) / elapsed)
            if elapsed > 0 and isinstance(last_dur, (int, float))
            else None
        )

        return ExperimentRunResult(
            scenario_id=workload[0].scenario_id,
            seed=seed,
            agent_count=agent_count,
            generated_requests=len(workload),
            edge_allowed=edge_allowed,
            edge_denied=edge_denied,
            edge_decisions=edge_decisions,
            edge_denial_reasons=edge_denial_reasons,
            edge_request_records=edge_request_records,
            processed_events=processed_events,
            processing_batches=len(batch_results),
            processing_seconds=elapsed,
            events_per_second=(
                processed_events / elapsed if elapsed > 0 else 0.0
            ),
            detected_runtime_count=len(detected_runtimes),
            detection_metrics=_detection_metrics(edge_request_records, detected_runtimes),
            enforcement_outcomes=enforcement_outcomes,
            recovery_outcomes=recovery_outcomes,
            pipeline_metrics=metrics,
            final_queue_size=pipeline.event_stream.size(),
            batch_results=batch_results,
            detection_latency_seconds=detection_latency_seconds,
            processing_latency_p50_ms=p50_ms,
            processing_latency_p95_ms=p95_ms,
            quarantine_recovery_seconds=quarantine_recovery_seconds,
            worker_utilization=worker_util,
            risk_classifications=risk_classifications,
        )

    finally:
        if pipeline.recovery_manager is not None:
            pipeline.recovery_manager.close()
        registry.close()
