from datetime import datetime, timezone
from typing import Any

from sentinelagent.interaction_graph import InteractionGraph
from sentinelagent.collusion import CollusionAssessor
from sentinelagent.detection_engine import DetectionConfig, MultidimensionalDetectionEngine
from sentinelagent.falkordb_graph import FalkorDBInteractionGraph
from sentinelagent.risk_engine import RiskConfig, RiskEngine


# Rejections caused by malformed/stale workflow context are recorded but
# are not treated as suspicious approval behaviour by themselves.
_SUSPICIOUS_APPROVAL_DENIAL_REASONS = frozenset({
    "INVALID_APPROVAL",
    "INVALID_SIGNATURE",
    "UNTRUSTED_ISSUER",
    "UNKNOWN_ISSUER",
    "ISSUER_NOT_ACTIVE",
    "ISSUER_NOT_AUTHORIZED",
    "UNKNOWN_SUBJECT",
    "SUBJECT_NOT_ACTIVE",
    "SELF_APPROVAL_NOT_ALLOWED",
    "OPERATION_NOT_AUTHORIZED",
    "OPERATION_MISMATCH",
    "REPLAYED",
    "INVALID_VALIDITY_WINDOW",
})


def _parse_timestamp(timestamp: str) -> datetime:
    """Parse an ISO 8601 timestamp and normalize it to UTC.

    Timestamps without timezone information are interpreted as UTC.
    Timestamps with timezone information are converted to UTC.
    Invalid timestamps raise ValueError for the caller to handle.
    """
    parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)

    return parsed.astimezone(timezone.utc)


# APPROVAL_BEHAVIOR_ANALYSIS_V1
class AnalysisEngine:
    """
    Produces structured evidence from a completed batch of security events.

    The analysis performs:
    - event counting
    - event ID collection
    - event counts by source runtime
    - interaction counts between source and target runtimes
    - repeated interaction detection
    - shared-target interaction detection
    - interaction graph construction
    - pairwise coordination evidence
    - group coordination evidence
    - runtime activity window tracking
    - runtime event-rate calculation
    - runtime risk assessment
    """

    def __init__(
        self,
        *,
        detection_engine: MultidimensionalDetectionEngine | None = None,
        risk_engine: RiskEngine | None = None,
        detection_config: DetectionConfig | None = None,
        risk_config: RiskConfig | None = None,
        falkordb_graph: FalkorDBInteractionGraph | None = None,
    ) -> None:
        self.detection_engine = detection_engine or MultidimensionalDetectionEngine(
            config=detection_config,
            falkordb_graph=falkordb_graph,
        )
        self.risk_engine = risk_engine or RiskEngine(config=risk_config)

    def analyze(
        self,
        batch: list[Any],
        *,
        cumulative_interactions: dict[str, dict[str, int]] | None = None,
    ) -> dict[str, Any]:
        """
        Analyze one completed event batch.

        Returns:
            A dictionary containing event, interaction, graph,
            behavioral, temporal, and risk evidence.
        """
        events_by_source_runtime: dict[str, int] = {}
        runtime_target_interactions: dict[str, dict[str, int]] = {}
        runtime_activity_windows: dict[str, dict[str, str]] = {}
        source_event_timestamps: dict[str, list[str]] = {}
        event_ids: list[str] = []
        invalid_events = 0
        response_event_count = 0
        approval_event_count = 0
        approval_decisions_by_issuer: dict[str, dict[str, int]] = {}
        approval_denials_by_reason: dict[str, int] = {}
        suspicious_denials_by_issuer: dict[str, int] = {}
        suspicious_denials_by_issuer_subject: dict[str, dict[str, int]] = {}

        for event in batch:
            if not isinstance(event, dict):
                invalid_events += 1
                continue

            event_id = event.get("event_id")

            if not isinstance(event_id, str) or not event_id.strip():
                invalid_events += 1
            else:
                event_ids.append(event_id)

            event_type = event.get("event_type")
            if event_type == "APPROVAL_VERIFICATION":
                # Approval decisions are security evidence, not ordinary agent
                # messages. Keep them separate from the communication graph.
                issuer_runtime_id = event.get("issuer_runtime_id")
                subject_runtime_id = event.get("subject_runtime_id")
                decision = event.get("decision")
                reason = event.get("decision_reason", event.get("reason"))
                if (
                    not isinstance(issuer_runtime_id, str)
                    or not issuer_runtime_id.strip()
                    or not isinstance(subject_runtime_id, str)
                    or not subject_runtime_id.strip()
                    or not isinstance(decision, str)
                    or decision not in ("ALLOW", "DENY")
                    or not isinstance(reason, str)
                    or not reason.strip()
                ):
                    invalid_events += 1
                    continue

                approval_event_count += 1
                issuer_decisions = approval_decisions_by_issuer.setdefault(
                    issuer_runtime_id, {"ALLOW": 0, "DENY": 0}
                )
                issuer_decisions[decision] += 1

                if decision == "DENY":
                    approval_denials_by_reason[reason] = (
                        approval_denials_by_reason.get(reason, 0) + 1
                    )
                    if reason in _SUSPICIOUS_APPROVAL_DENIAL_REASONS:
                        suspicious_denials_by_issuer[issuer_runtime_id] = (
                            suspicious_denials_by_issuer.get(issuer_runtime_id, 0) + 1
                        )
                        subject_counts = suspicious_denials_by_issuer_subject.setdefault(
                            issuer_runtime_id, {}
                        )
                        subject_counts[subject_runtime_id] = (
                            subject_counts.get(subject_runtime_id, 0) + 1
                        )
                continue

            source_runtime_id = event.get("source_runtime_id")
            if "source_runtime_id" not in event:
                source_agent = event.get("source_agent")
                if isinstance(source_agent, dict):
                    source_runtime_id = source_agent.get("runtime_id")

            if (
                not isinstance(source_runtime_id, str)
                or not source_runtime_id.strip()
            ):
                invalid_events += 1
                continue

            events_by_source_runtime[source_runtime_id] = (
                events_by_source_runtime.get(source_runtime_id, 0) + 1
            )

            target_runtime_id = event.get("target_runtime_id")
            if "target_runtime_id" not in event:
                target_agent = event.get("target_agent")
                if isinstance(target_agent, dict):
                    target_runtime_id = target_agent.get("runtime_id")

            is_response_event = event.get("action") == "RETURN_RESPONSE"
            if is_response_event:
                response_event_count += 1

            if target_runtime_id is not None:
                if (
                    not isinstance(target_runtime_id, str)
                    or not target_runtime_id.strip()
                ):
                    invalid_events += 1
                elif not is_response_event:
                    # A gateway response is part of the same exchange, not
                    # an independently initiated reciprocal interaction.
                    interactions = runtime_target_interactions.setdefault(
                        source_runtime_id, {}
                    )
                    interactions[target_runtime_id] = (
                        interactions.get(target_runtime_id, 0) + 1
                    )

            timestamp = event.get("timestamp")

            if timestamp is None:
                continue

            try:
                parsed_timestamp = _parse_timestamp(timestamp)
            except (ValueError, TypeError, AttributeError):
                continue

            normalized_timestamp = parsed_timestamp.isoformat()
            source_event_timestamps.setdefault(source_runtime_id, []).append(
                normalized_timestamp
            )

            if source_runtime_id not in runtime_activity_windows:
                runtime_activity_windows[source_runtime_id] = {
                    "first_event_timestamp": normalized_timestamp,
                    "last_event_timestamp": normalized_timestamp,
                }
            else:
                current_window = runtime_activity_windows[source_runtime_id]
                first_timestamp = _parse_timestamp(
                    current_window["first_event_timestamp"]
                )
                last_timestamp = _parse_timestamp(
                    current_window["last_event_timestamp"]
                )

                if parsed_timestamp < first_timestamp:
                    current_window["first_event_timestamp"] = (
                        normalized_timestamp
                    )

                if parsed_timestamp > last_timestamp:
                    current_window["last_event_timestamp"] = (
                        normalized_timestamp
                    )

        runtime_event_rates: dict[str, float] = {}

        for source_runtime_id, count in events_by_source_runtime.items():
            activity_window = runtime_activity_windows.get(source_runtime_id)

            if activity_window is None:
                runtime_event_rates[source_runtime_id] = 0.0
                continue

            first_timestamp = _parse_timestamp(
                activity_window["first_event_timestamp"]
            )
            last_timestamp = _parse_timestamp(
                activity_window["last_event_timestamp"]
            )

            duration_seconds = (
                last_timestamp - first_timestamp
            ).total_seconds()

            if duration_seconds <= 0:
                runtime_event_rates[source_runtime_id] = 0.0
            else:
                runtime_event_rates[source_runtime_id] = (
                    count / duration_seconds
                )

        repeated_runtime_interactions: dict[str, dict[str, int]] = {}

        for source_runtime_id, interactions in runtime_target_interactions.items():
            repeated_interactions = {
                target_runtime_id: count
                for target_runtime_id, count in interactions.items()
                if count > 1
            }

            if repeated_interactions:
                repeated_runtime_interactions[source_runtime_id] = (
                    repeated_interactions
                )

        target_source_interactions: dict[str, dict[str, int]] = {}

        for source_runtime_id, interactions in runtime_target_interactions.items():
            for target_runtime_id, count in interactions.items():
                if count <= 1:
                    continue

                target_source_interactions.setdefault(target_runtime_id, {})[
                    source_runtime_id
                ] = count

        shared_target_interactions = {
            target_runtime_id: source_interactions
            for target_runtime_id, source_interactions in target_source_interactions.items()
            if len(source_interactions) > 1
        }

        interaction_graph = InteractionGraph(runtime_target_interactions)

        runtime_risk_assessments: dict[str, dict[str, Any]] = {}

        all_runtime_ids = set(events_by_source_runtime)

        for source_runtime_id in all_runtime_ids:
            risk_score = 0
            reasons: list[str] = []

            repeated_targets = repeated_runtime_interactions.get(
                source_runtime_id, {}
            )

            if repeated_targets:
                risk_score += 20
                reasons.append("REPEATED_TARGET_INTERACTIONS")

            shared_targets = [
                target_runtime_id
                for target_runtime_id, source_interactions
                in shared_target_interactions.items()
                if source_runtime_id in source_interactions
            ]

            if shared_targets:
                risk_score += 30
                reasons.append("SHARED_TARGET_INTERACTIONS")

            if risk_score >= 50:
                risk_level = "HIGH"
            elif risk_score >= 20:
                risk_level = "MEDIUM"
            else:
                risk_level = "LOW"

            runtime_risk_assessments[source_runtime_id] = {
                "risk_score": risk_score,
                "risk_level": risk_level,
                "reasons": reasons,
            }

        result = {
            "event_count": len(batch),
            "event_ids": event_ids,
            "invalid_events": invalid_events,
            "events_by_source_runtime": events_by_source_runtime,
            "runtime_target_interactions": runtime_target_interactions,
            "repeated_runtime_interactions": repeated_runtime_interactions,
            "shared_target_interactions": shared_target_interactions,
            "interaction_graph": interaction_graph.snapshot(),
            "collusion_assessment": CollusionAssessor().assess(runtime_target_interactions),
            "runtime_activity_windows": runtime_activity_windows,
            "runtime_event_rates": runtime_event_rates,
            "runtime_risk_assessments": runtime_risk_assessments,
        }
        if response_event_count:
            result["response_event_count"] = response_event_count
        if approval_event_count:
            result["approval_behavior"] = {
                "event_count": approval_event_count,
                "decisions_by_issuer": approval_decisions_by_issuer,
                "denials_by_reason": approval_denials_by_reason,
                "suspicious_denials_by_issuer": suspicious_denials_by_issuer,
                "suspicious_denials_by_issuer_subject": (
                    suspicious_denials_by_issuer_subject
                ),
            }

        if source_event_timestamps:
            result["source_event_timestamps"] = source_event_timestamps

        detection = self.detection_engine.analyze(
            batch,
            cumulative_interactions=cumulative_interactions,
        )
        risk_assessments = self.risk_engine.assess(
            detection["dimension_results"],
            [ev for ev in batch if isinstance(ev, dict)],
        )
        result["multidimensional_detection"] = detection["agents"]
        result["graph_backend_status"] = detection["graph_backend_status"]
        serialized_risks: dict[str, dict[str, Any]] = {}
        for agent_id, assessment in risk_assessments.items():
            item = assessment.to_dict()
            dim_scores = item.get("dimension_scores", {})
            if (
                item.get("classification") == "SUSPICIOUS"
                and item.get("dimensions_triggered") == ["graph"]
                and float(item.get("risk_score", 0.0)) < self.risk_engine.config.suspicious_threshold
                and all(
                    float(dim_scores.get(k, 0.0)) == 0.0
                    for k in ("behavioral", "temporal", "policy", "data_impact")
                )
            ):
                item["classification"] = "NORMAL"
                item["recommended_response"] = "MONITOR"
                if "recommended_actions" in item:
                    item["recommended_actions"] = ["MONITOR"]
            serialized_risks[agent_id] = item
        result["risk_assessments"] = serialized_risks
        return result


if __name__ == "__main__":
    pass
