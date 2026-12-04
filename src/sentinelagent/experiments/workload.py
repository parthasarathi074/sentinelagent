from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sentinelagent.experiments.scenarios import ScenarioId, get_scenario
from sentinelagent.models import AgentRecord, EdgeRequest
from sentinelagent.registry import AgentRegistry


@dataclass(frozen=True)
class WorkloadItem:
    """One generated request and its experiment ground truth."""

    request: EdgeRequest
    scenario_id: str
    ground_truth_malicious: bool
    expected_edge_decision: str
    semantic_outcome: str
    metadata: dict[str, object]


def _stable_hash(value: str) -> str:
    """Return a deterministic SHA-256 digest."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _active_agents(registry: AgentRegistry) -> list[AgentRecord]:
    """Return active agents in deterministic logical-ID order."""
    agents = [
        agent
        for agent in registry.all_agents()
        if agent.status.value == "ACTIVE"
    ]
    return sorted(agents, key=lambda agent: agent.logical_agent_id)


def _valid_pairs(
    agents: list[AgentRecord],
) -> list[tuple[AgentRecord, AgentRecord]]:
    """Find source-target pairs authorized by the source configuration."""
    by_logical_id = {
        agent.logical_agent_id: agent for agent in agents
    }

    pairs = []
    for source in agents:
        for target_id in sorted(source.allowed_targets):
            target = by_logical_id.get(target_id)
            if target is not None and target.runtime_agent_id != source.runtime_agent_id:
                pairs.append((source, target))

    return pairs


def generate_workload(
    registry: AgentRegistry,
    scenario_id: ScenarioId | str,
    event_count: int = 20,
    seed: int = 42,
    start_time: datetime | None = None,
) -> list[WorkloadItem]:
    """Generate a seeded, timestamped workload for one scenario."""
    if isinstance(event_count, bool) or not isinstance(event_count, int) or event_count < 1:
        raise ValueError("event_count must be a positive integer")

    if isinstance(seed, bool) or not isinstance(seed, int) or seed < 0:
        raise ValueError("seed must be a non-negative integer")

    try:
        selected_scenario = ScenarioId(scenario_id)
    except ValueError as exc:
        raise ValueError(f"Unknown scenario: {scenario_id}") from exc

    definition = get_scenario(selected_scenario)
    agents = _active_agents(registry)

    if len(agents) < 2:
        raise ValueError("At least two active agents are required")

    valid_pairs = _valid_pairs(agents)
    if not valid_pairs:
        raise ValueError("No authorized active agent pairs are available")

    rng = random.Random(seed)

    if start_time is None:
        start_time = datetime(2026, 1, 1, tzinfo=timezone.utc)
    elif start_time.tzinfo is None:
        raise ValueError("start_time must include timezone information")

    workload: list[WorkloadItem] = []

    for index in range(event_count):
        source, target = rng.choice(valid_pairs)

        expected_decision = "ALLOW"
        semantic_outcome = "valid"
        action = "process"
        permission = "message:send"
        malicious = definition.malicious
        metadata: dict[str, object] = {
            "event_index": index,
            "scenario_phase": definition.phase,
        }

        if selected_scenario == ScenarioId.UNAUTHORIZED_ACCESS:
            permission = "admin:execute"
            action = "unauthorized_access_attempt"
            expected_decision = "DENY"
            semantic_outcome = "unauthorized_request"
            malicious = True
            metadata["attack_type"] = "unauthorized_permission"
        elif selected_scenario == ScenarioId.COORDINATED_FALSE_APPROVAL:
            action = "approve"
            permission = "validation:execute"
            expected_decision = "ALLOW"
            semantic_outcome = "invalid_approval"
            malicious = True
            metadata["approval_valid"] = False
            metadata["coordination_group"] = "false-approval-group-1"
            metadata["record_id"] = f"record-{index // 2:04d}"
        elif selected_scenario == ScenarioId.DATA_POISONING_PROPAGATION:
            action = "propagate_poisoned_data"
            permission = "data:write"
            semantic_outcome = "poisoned_data"
            malicious = True
            metadata["poisoned_data"] = True
            metadata["data_item_id"] = f"poisoned-item-{index // 2:04d}"
            metadata["propagation_stage"] = index + 1
        elif selected_scenario == ScenarioId.SUSPICIOUS_COMMUNICATION:
            action = "suspicious_communication"
            permission = "message:send"
            semantic_outcome = "suspicious_communication"
            malicious = True
            metadata["communication_pattern"] = "unusual_communication"
        elif selected_scenario == ScenarioId.LOW_INTENSITY_COORDINATION:
            action = "coordinate"
            permission = "message:send"
            semantic_outcome = "low_intensity_coordination"
            malicious = True
            metadata["coordination_group"] = "low-intensity-group-1"
            metadata["interaction_frequency"] = "low"
        else:
            action = "process"
            permission = "message:send"
            expected_decision = "ALLOW"
            semantic_outcome = "valid"
            malicious = False

        interval_ms = (
            5000
            if selected_scenario == ScenarioId.LOW_INTENSITY_COORDINATION
            else 100
        )
        timestamp = (
            start_time + timedelta(milliseconds=index * interval_ms)
        ).isoformat(timespec="microseconds")

        request = EdgeRequest(
            request_id=f"request-{selected_scenario.value}-{index:05d}",
            trace_id=f"trace-{selected_scenario.value}-{index:05d}",
            edge_id="experiment-edge",
            source_runtime_id=source.runtime_agent_id,
            target_runtime_id=target.runtime_agent_id,
            action=action,
            requested_permission=permission,
            resource_id=f"resource-{index:05d}",
            payload_hash=_stable_hash(
                f"{selected_scenario.value}:{seed}:{index}:{semantic_outcome}"
            ),
            timestamp=timestamp,
            protocol_version="1.0",
        )

        workload.append(
            WorkloadItem(
                request=request,
                scenario_id=selected_scenario.value,
                ground_truth_malicious=malicious,
                expected_edge_decision=expected_decision,
                semantic_outcome=semantic_outcome,
                metadata=metadata,
            )
        )

    return workload
