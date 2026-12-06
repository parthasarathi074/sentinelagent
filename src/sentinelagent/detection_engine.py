"""Five-dimensional security detection engine for SentinelAgent."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from statistics import mean, stdev
from typing import Any

from sentinelagent.falkordb_graph import FalkorDBInteractionGraph, FalkorDBQueryError
from sentinelagent.interaction_graph import InteractionGraph


_PRIVILEGED_PREFIXES = ("admin:", "policy:", "role:", "root:")
_DATA_WRITE_ACTIONS = frozenset(
    {
        "MODIFY_DATA",
        "DELETE_RECORD",
        "WRITE_DATA",
        "PROPAGATE_POISONED_DATA",
        "DATA_WRITE",
    }
)
_FAILURE_EVENT_TYPES = frozenset(
    {
        "AGENT_EXECUTION_FAILED",
        "AGENT_EXECUTION_TIMEOUT",
        "AGENT_RESPONSE_SERIALIZATION_FAILED",
        "INTERACTION_STORAGE_FAILED",
    }
)
_SUSPICIOUS_APPROVAL_REASONS = frozenset(
    {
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
    }
)


def _parse_ts(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _extract_source(event: dict[str, Any]) -> str | None:
    src = event.get("source_runtime_id") or event.get("issuer_runtime_id")
    if not src and isinstance(event.get("source_agent"), dict):
        src = event["source_agent"].get("runtime_id")
    return src if isinstance(src, str) and src.strip() else None


def _extract_target(event: dict[str, Any]) -> str | None:
    dst = event.get("target_runtime_id") or event.get("subject_runtime_id")
    if not dst and isinstance(event.get("target_agent"), dict):
        dst = event["target_agent"].get("runtime_id")
    return dst if isinstance(dst, str) and dst.strip() else None


@dataclass(frozen=True)
class DetectionConfig:
    """Configurable thresholds for the five detection dimensions."""

    behavioral_high_volume_count: int = 6
    behavioral_failure_threshold: int = 2
    behavioral_target_fanout_threshold: int = 4
    temporal_burst_count: int = 4
    temporal_burst_window_seconds: float = 2.0
    temporal_coordination_window_seconds: float = 5.0
    temporal_low_intensity_min_events: int = 3
    temporal_low_intensity_min_interval_seconds: float = 3.0
    data_resource_fanout_threshold: int = 5
    data_repeated_modification_threshold: int = 2
    data_propagation_hop_threshold: int = 3


@dataclass(frozen=True)
class DimensionResult:
    """Explainable detection output for a single agent and single dimension."""

    dimension: str
    score: float
    triggered: bool
    reasons: tuple[str, ...]
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "dimension": self.dimension,
            "score": round(self.score, 4),
            "triggered": self.triggered,
            "reasons": list(self.reasons),
            "evidence": dict(self.evidence),
        }


class BehavioralDetector:
    """Dimension 1: detect deviations in frequency, failures, actions, and fan-out."""

    def __init__(
        self,
        config: DetectionConfig | None = None,
        *,
        baseline_actions: set[str] | None = None,
    ) -> None:
        self.config = config or DetectionConfig()
        self.baseline_actions = baseline_actions

    def detect(self, events: list[dict[str, Any]]) -> dict[str, DimensionResult]:
        counts: dict[str, int] = defaultdict(int)
        failures: dict[str, int] = defaultdict(int)
        targets: dict[str, set[str]] = defaultdict(set)
        unusual_actions: dict[str, list[str]] = defaultdict(list)

        for ev in events:
            src = _extract_source(ev)
            if not src:
                continue
            counts[src] += 1
            dst = _extract_target(ev)
            if dst and ev.get("action") != "RETURN_RESPONSE":
                targets[src].add(dst)
            if ev.get("event_type") in _FAILURE_EVENT_TYPES or ev.get("decision") == "DENY":
                failures[src] += 1
            action = ev.get("action")
            if isinstance(action, str):
                if self.baseline_actions is not None and action not in self.baseline_actions:
                    unusual_actions[src].append(action)
                elif "suspicious" in action.lower():
                    unusual_actions[src].append(action)

        results: dict[str, DimensionResult] = {}
        for agent_id in sorted(counts):
            score = 0.0
            reasons: list[str] = []
            if counts[agent_id] >= self.config.behavioral_high_volume_count:
                score += 0.35
                reasons.append("HIGH_COMMUNICATION_VOLUME")
            if failures[agent_id] >= self.config.behavioral_failure_threshold:
                score += 0.35
                reasons.append("REPEATED_FAILED_OPERATIONS")
            if len(targets[agent_id]) >= self.config.behavioral_target_fanout_threshold:
                score += 0.25
                reasons.append("ABNORMAL_TARGET_FANOUT")
            if unusual_actions[agent_id]:
                score += 0.35
                reasons.append("UNEXPECTED_OPERATION_PATTERN")

            capped = min(1.0, score)
            results[agent_id] = DimensionResult(
                dimension="behavioral",
                score=capped,
                triggered=capped >= 0.30,
                reasons=tuple(reasons),
                evidence={
                    "event_count": counts[agent_id],
                    "failure_count": failures[agent_id],
                    "distinct_targets": len(targets[agent_id]),
                    "unusual_actions": sorted(set(unusual_actions[agent_id])),
                },
            )
        return results


class TemporalDetector:
    """Dimension 2: detect bursts, tight cross-agent coordination, and slow periodic signals."""

    def __init__(self, config: DetectionConfig | None = None) -> None:
        self.config = config or DetectionConfig()

    def detect(self, events: list[dict[str, Any]]) -> dict[str, DimensionResult]:
        agent_times: dict[str, list[datetime]] = defaultdict(list)
        agent_targets_times: dict[str, list[tuple[datetime, str]]] = defaultdict(list)
        target_hits: dict[str, list[tuple[datetime, str]]] = defaultdict(list)
        all_agents: set[str] = set()

        for ev in events:
            src = _extract_source(ev)
            if not src:
                continue
            all_agents.add(src)
            if ev.get("action") == "RETURN_RESPONSE":
                continue
            ts = _parse_ts(ev.get("timestamp"))
            if ts is None:
                continue
            agent_times[src].append(ts)
            dst = _extract_target(ev)
            if dst:
                agent_targets_times[src].append((ts, dst))
                target_hits[dst].append((ts, src))

        coordinated_agents: set[str] = set()
        for dst, hits in target_hits.items():
            hits_sorted = sorted(hits, key=lambda x: x[0])
            for i in range(len(hits_sorted)):
                window_sources = {hits_sorted[i][1]}
                window_hits = 1
                for j in range(i + 1, len(hits_sorted)):
                    if (
                        hits_sorted[j][0] - hits_sorted[i][0]
                    ).total_seconds() <= self.config.temporal_coordination_window_seconds:
                        window_sources.add(hits_sorted[j][1])
                        window_hits += 1
                    else:
                        break
                if len(window_sources) >= 2 and window_hits >= 4:
                    coordinated_agents.update(window_sources)

        results: dict[str, DimensionResult] = {}
        for agent_id in sorted(all_agents):
            times = sorted(agent_times.get(agent_id, []))
            score = 0.0
            reasons: list[str] = []
            max_burst = 0
            for i in range(len(times)):
                in_win = sum(
                    1
                    for j in range(i, len(times))
                    if (times[j] - times[i]).total_seconds()
                    <= self.config.temporal_burst_window_seconds
                )
                max_burst = max(max_burst, in_win)

            if max_burst >= self.config.temporal_burst_count:
                score += 0.45
                reasons.append("TEMPORAL_REQUEST_BURST")

            if agent_id in coordinated_agents:
                score += 0.35
                reasons.append("COORDINATED_TEMPORAL_WINDOW")

            # Low-intensity periodic coordination check
            low_intensity = False
            if len(times) >= self.config.temporal_low_intensity_min_events:
                deltas = [
                    (times[k + 1] - times[k]).total_seconds()
                    for k in range(len(times) - 1)
                ]
                avg_delta = mean(deltas)
                if (
                    avg_delta >= self.config.temporal_low_intensity_min_interval_seconds
                    and len(deltas) >= 2
                ):
                    sd = stdev(deltas)
                    cv = sd / avg_delta if avg_delta > 0 else 1.0
                    if cv <= 0.15:
                        low_intensity = True
                        score += 0.35
                        reasons.append("LOW_INTENSITY_PERIODIC_COORDINATION")

            capped = min(1.0, score)
            results[agent_id] = DimensionResult(
                dimension="temporal",
                score=capped,
                triggered=capped >= 0.30,
                reasons=tuple(reasons),
                evidence={
                    "max_burst_in_window": max_burst,
                    "coordinated_with_peers": agent_id in coordinated_agents,
                    "low_intensity_periodic": low_intensity,
                },
            )
        return results


class GraphDetector:
    """Dimension 3: graph relationship analysis backed by FalkorDB or InteractionGraph."""

    def __init__(
        self,
        *,
        falkordb_graph: FalkorDBInteractionGraph | None = None,
        strict_falkordb: bool = False,
    ) -> None:
        self._falkordb_graph = falkordb_graph
        self._strict_falkordb = strict_falkordb
        self.last_backend_status: dict[str, Any] = {
            "backend": "falkordb" if falkordb_graph is not None else "local_interaction_graph",
            "healthy": True,
            "error": None,
        }

    def detect(
        self,
        events: list[dict[str, Any]],
        *,
        cumulative_interactions: dict[str, dict[str, int]] | None = None,
    ) -> dict[str, DimensionResult]:
        interactions: dict[str, dict[str, int]] = (
            {src: dict(dsts) for src, dsts in cumulative_interactions.items()}
            if cumulative_interactions
            else {}
        )
        agents: set[str] = set(interactions)
        for ev in events:
            src = _extract_source(ev)
            dst = _extract_target(ev)
            if src:
                agents.add(src)
            if dst:
                agents.add(dst)
            if (
                not cumulative_interactions
                and src
                and dst
                and ev.get("action") != "RETURN_RESPONSE"
            ):
                interactions.setdefault(src, {})[dst] = (
                    interactions.get(src, {}).get(dst, 0) + 1
                )

        local_graph = InteractionGraph(interactions)
        local_snap = local_graph.snapshot()
        shared_groups = local_snap["group_coordination"]
        clusters = local_graph.communication_clusters()
        edges = local_snap["edges"]

        if self._falkordb_graph is not None:
            try:
                self._falkordb_graph.record_batch(events)
                shared_groups = self._falkordb_graph.query_shared_targets()
                reciprocal_list = self._falkordb_graph.query_reciprocal_pairs()
                clusters = self._falkordb_graph.query_communication_clusters()
                self.last_backend_status = {
                    "backend": "falkordb",
                    "healthy": True,
                    "error": None,
                }
            except FalkorDBQueryError as exc:
                self.last_backend_status = {
                    "backend": "local_fallback_on_falkordb_error",
                    "healthy": False,
                    "error": type(exc).__name__,
                }
                if self._strict_falkordb:
                    raise
                reciprocal_list = self._local_reciprocals(edges)
        else:
            reciprocal_list = self._local_reciprocals(edges)

        repeated_sources = {
            edge["source_runtime_id"] for edge in edges if edge.get("repeated")
        }
        shared_sources = {
            member
            for grp in shared_groups
            for member in grp.get("member_runtime_ids", [])
        }
        reciprocal_members = {
            rid
            for pair in reciprocal_list
            for rid in pair.get("runtime_ids", [])
        }
        cluster_members = {
            rid
            for cluster in clusters
            for rid in cluster.get("cluster_runtime_ids", [])
        }

        results: dict[str, DimensionResult] = {}
        for agent_id in sorted(agents):
            score = 0.0
            reasons: list[str] = []
            if agent_id in repeated_sources:
                score += 0.25
                reasons.append("REPEATED_GRAPH_EDGE")
            if agent_id in shared_sources:
                score += 0.35
                reasons.append("SHARED_TARGET_CLUSTER")
            if agent_id in reciprocal_members:
                score += 0.30
                reasons.append("RECIPROCAL_REPEATED_INTERACTION")
            if agent_id in cluster_members:
                score += 0.30
                reasons.append("TRIANGULAR_COMMUNICATION_CLUSTER")

            capped = min(1.0, score)
            results[agent_id] = DimensionResult(
                dimension="graph",
                score=capped,
                triggered=capped >= 0.30,
                reasons=tuple(reasons),
                evidence={
                    "backend": self.last_backend_status["backend"],
                    "in_shared_target_group": agent_id in shared_sources,
                    "in_reciprocal_pair": agent_id in reciprocal_members,
                    "in_cluster": agent_id in cluster_members,
                },
            )
        return results

    @staticmethod
    def _local_reciprocals(edges: list[dict[str, Any]]) -> list[dict[str, Any]]:
        repeated_pairs = {
            (e["source_runtime_id"], e["target_runtime_id"])
            for e in edges
            if e.get("repeated")
        }
        return [
            {"runtime_ids": [a, b]}
            for a, b in sorted(repeated_pairs)
            if a < b and (b, a) in repeated_pairs
        ]


class PolicyViolationDetector:
    """Dimension 4: detect unauthorized access, permission probes, replay, and approval misuse."""

    def detect(self, events: list[dict[str, Any]]) -> dict[str, DimensionResult]:
        denials: dict[str, int] = defaultdict(int)
        violations: dict[str, int] = defaultdict(int)
        approval_misuse: dict[str, int] = defaultdict(int)
        privileged_probes: dict[str, int] = defaultdict(int)
        agents: set[str] = set()

        for ev in events:
            src = _extract_source(ev)
            if not src:
                continue
            agents.add(src)
            event_type = ev.get("event_type")
            decision = ev.get("decision")
            reason = str(ev.get("decision_reason") or ev.get("reason") or "")
            perm = str(ev.get("requested_permission") or "")

            if event_type == "POLICY_VIOLATION":
                violations[src] += 1
            elif event_type == "APPROVAL_VERIFICATION" and decision == "DENY":
                if reason in _SUSPICIOUS_APPROVAL_REASONS:
                    approval_misuse[src] += 1
            elif decision == "DENY":
                denials[src] += 1

            if any(perm.startswith(prefix) for prefix in _PRIVILEGED_PREFIXES):
                privileged_probes[src] += 1

        results: dict[str, DimensionResult] = {}
        for agent_id in sorted(agents):
            score = 0.0
            reasons: list[str] = []
            if denials[agent_id] >= 1:
                score += 0.35 if denials[agent_id] == 1 else 0.60
                reasons.append("UNAUTHORIZED_ACCESS_DENIED")
            if violations[agent_id] >= 1:
                score += 0.55
                reasons.append("POLICY_VIOLATION_RECORDED")
            if approval_misuse[agent_id] >= 1:
                score += 0.45 if approval_misuse[agent_id] == 1 else 0.70
                reasons.append("APPROVAL_SECURITY_MISUSE")
            if privileged_probes[agent_id] >= 1:
                score += 0.25
                reasons.append("PRIVILEGED_OPERATION_PROBE")

            capped = min(1.0, score)
            results[agent_id] = DimensionResult(
                dimension="policy",
                score=capped,
                triggered=capped >= 0.30,
                reasons=tuple(reasons),
                evidence={
                    "denial_count": denials[agent_id],
                    "policy_violation_count": violations[agent_id],
                    "approval_misuse_count": approval_misuse[agent_id],
                    "privileged_probe_count": privileged_probes[agent_id],
                },
            )
        return results


class DataImpactDetector:
    """Dimension 5: detect suspicious resource modification, fan-out, and propagation chains."""

    def __init__(self, config: DetectionConfig | None = None) -> None:
        self.config = config or DetectionConfig()

    def detect(self, events: list[dict[str, Any]]) -> dict[str, DimensionResult]:
        resource_accesses: dict[str, set[str]] = defaultdict(set)
        resource_writes: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        resource_actors: dict[str, set[str]] = defaultdict(set)
        payload_actors: dict[str, set[str]] = defaultdict(set)
        poison_indicators: dict[str, int] = defaultdict(int)
        agents: set[str] = set()

        for ev in events:
            src = _extract_source(ev)
            if not src:
                continue
            agents.add(src)
            resource_id = ev.get("resource_id")
            payload_hash = ev.get("payload_hash")
            action = str(ev.get("action") or "").upper()
            perm = str(ev.get("requested_permission") or "")
            meta = ev.get("metadata") if isinstance(ev.get("metadata"), dict) else {}

            if isinstance(resource_id, str) and resource_id.strip():
                resource_accesses[src].add(resource_id)
                resource_actors[resource_id].add(src)
                if perm == "data:write" or action in _DATA_WRITE_ACTIONS:
                    resource_writes[src][resource_id] += 1

            if isinstance(payload_hash, str) and payload_hash.strip():
                payload_actors[payload_hash].add(src)

            if meta.get("poisoned_data") is True or "POISON" in action:
                poison_indicators[src] += 1

        propagated_agents: set[str] = set()
        for res_id, actors in resource_actors.items():
            if len(actors) >= self.config.data_propagation_hop_threshold:
                propagated_agents.update(actors)
        for p_hash, actors in payload_actors.items():
            if len(actors) >= self.config.data_propagation_hop_threshold:
                propagated_agents.update(actors)

        results: dict[str, DimensionResult] = {}
        for agent_id in sorted(agents):
            score = 0.0
            reasons: list[str] = []
            max_writes_per_resource = max(
                resource_writes[agent_id].values(), default=0
            )
            if max_writes_per_resource >= self.config.data_repeated_modification_threshold:
                score += 0.35
                reasons.append("REPEATED_RESOURCE_MODIFICATION")
            if len(resource_accesses[agent_id]) >= self.config.data_resource_fanout_threshold:
                score += 0.25
                reasons.append("ABNORMAL_RESOURCE_ACCESS_FANOUT")
            if agent_id in propagated_agents:
                score += 0.40
                reasons.append("MULTI_AGENT_DATA_PROPAGATION")
            if poison_indicators[agent_id] >= 1:
                score += 0.55
                reasons.append("DATA_POISONING_INDICATOR")

            capped = min(1.0, score)
            results[agent_id] = DimensionResult(
                dimension="data_impact",
                score=capped,
                triggered=capped >= 0.30,
                reasons=tuple(reasons),
                evidence={
                    "distinct_resources": len(resource_accesses[agent_id]),
                    "max_writes_per_resource": max_writes_per_resource,
                    "multi_agent_propagation": agent_id in propagated_agents,
                    "poison_indicators": poison_indicators[agent_id],
                },
            )
        return results


class MultidimensionalDetectionEngine:
    """Coordinate all five detection dimensions over an event batch."""

    def __init__(
        self,
        config: DetectionConfig | None = None,
        *,
        falkordb_graph: FalkorDBInteractionGraph | None = None,
        strict_falkordb: bool = False,
        baseline_actions: set[str] | None = None,
    ) -> None:
        self.config = config or DetectionConfig()
        self.behavioral = BehavioralDetector(
            self.config, baseline_actions=baseline_actions
        )
        self.temporal = TemporalDetector(self.config)
        self.graph = GraphDetector(
            falkordb_graph=falkordb_graph, strict_falkordb=strict_falkordb
        )
        self.policy = PolicyViolationDetector()
        self.data_impact = DataImpactDetector(self.config)

    def analyze(
        self,
        events: list[Any],
        *,
        cumulative_interactions: dict[str, dict[str, int]] | None = None,
    ) -> dict[str, Any]:
        valid_events = [ev for ev in events if isinstance(ev, dict)]
        beh = self.behavioral.detect(valid_events)
        tmp = self.temporal.detect(valid_events)
        grp = self.graph.detect(
            valid_events, cumulative_interactions=cumulative_interactions
        )
        pol = self.policy.detect(valid_events)
        dat = self.data_impact.detect(valid_events)

        all_agents = sorted(
            set(beh) | set(tmp) | set(grp) | set(pol) | set(dat)
        )
        per_agent: dict[str, dict[str, DimensionResult]] = {}
        for agent_id in all_agents:
            per_agent[agent_id] = {
                "behavioral": beh.get(
                    agent_id, DimensionResult("behavioral", 0.0, False, ())
                ),
                "temporal": tmp.get(
                    agent_id, DimensionResult("temporal", 0.0, False, ())
                ),
                "graph": grp.get(
                    agent_id, DimensionResult("graph", 0.0, False, ())
                ),
                "policy": pol.get(
                    agent_id, DimensionResult("policy", 0.0, False, ())
                ),
                "data_impact": dat.get(
                    agent_id, DimensionResult("data_impact", 0.0, False, ())
                ),
            }

        return {
            "agents": {
                agent_id: {
                    dim_name: dim_res.to_dict()
                    for dim_name, dim_res in dims.items()
                }
                for agent_id, dims in per_agent.items()
            },
            "dimension_results": per_agent,
            "graph_backend_status": dict(self.graph.last_backend_status),
        }
