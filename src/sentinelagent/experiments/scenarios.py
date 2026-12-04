from dataclasses import dataclass
from enum import Enum


class ScenarioId(str, Enum):
    NORMAL_OPERATION = "normal_operation"
    UNAUTHORIZED_ACCESS = "unauthorized_access"
    COORDINATED_FALSE_APPROVAL = "coordinated_false_approval"
    DATA_POISONING_PROPAGATION = "data_poisoning_propagation"
    SUSPICIOUS_COMMUNICATION = "suspicious_communication"
    LOW_INTENSITY_COORDINATION = "low_intensity_coordination"


@dataclass(frozen=True)
class ScenarioDefinition:
    scenario_id: ScenarioId
    name: str
    description: str
    malicious: bool
    phase: int


SCENARIOS = {
    ScenarioId.NORMAL_OPERATION: ScenarioDefinition(
        ScenarioId.NORMAL_OPERATION,
        "Normal Operation",
        "Agents exchange valid data through authorized communication.",
        False,
        1,
    ),
    ScenarioId.UNAUTHORIZED_ACCESS: ScenarioDefinition(
        ScenarioId.UNAUTHORIZED_ACCESS,
        "Unauthorized Access",
        "An agent attempts to access a resource without authorization.",
        True,
        1,
    ),
    ScenarioId.COORDINATED_FALSE_APPROVAL: ScenarioDefinition(
        ScenarioId.COORDINATED_FALSE_APPROVAL,
        "Coordinated False Approval",
        "Multiple agents coordinate to approve explicitly invalid data.",
        True,
        1,
    ),
    ScenarioId.DATA_POISONING_PROPAGATION: ScenarioDefinition(
        ScenarioId.DATA_POISONING_PROPAGATION,
        "Data Poisoning Propagation",
        "An explicitly labelled poisoned data item propagates between agents.",
        True,
        2,
    ),
    ScenarioId.SUSPICIOUS_COMMUNICATION: ScenarioDefinition(
        ScenarioId.SUSPICIOUS_COMMUNICATION,
        "Suspicious Communication",
        "Agents exhibit communication patterns selected for security analysis.",
        True,
        2,
    ),
    ScenarioId.LOW_INTENSITY_COORDINATION: ScenarioDefinition(
        ScenarioId.LOW_INTENSITY_COORDINATION,
        "Low-Intensity Coordination",
        "Agents coordinate through low-frequency interactions.",
        True,
        2,
    ),
}


CORE_SCENARIOS = (
    ScenarioId.NORMAL_OPERATION,
    ScenarioId.UNAUTHORIZED_ACCESS,
    ScenarioId.COORDINATED_FALSE_APPROVAL,
)

EXTENDED_SCENARIOS = (
    ScenarioId.DATA_POISONING_PROPAGATION,
    ScenarioId.SUSPICIOUS_COMMUNICATION,
    ScenarioId.LOW_INTENSITY_COORDINATION,
)


def get_scenario(scenario_id: ScenarioId) -> ScenarioDefinition:
    """Return the definition for a scenario."""
    return SCENARIOS[scenario_id]
