import random

from sentinelagent.models import AgentRecord
from sentinelagent.registry import AgentRegistry


ROLES = ("ingest", "validator", "processor", "coordinator")
PERMISSIONS = (
    "message:send",
    "validation:execute",
    "data:read",
    "data:write",
)


def create_agent_registry(
    agent_count: int = 5,
    seed: int = 42,
    *,
    approval_fixture: bool = False,
) -> AgentRegistry:
    """Create an isolated registry containing reproducible active agents."""
    if not 5 <= agent_count <= 10:
        raise ValueError("agent_count must be between 5 and 10")

    rng = random.Random(seed)
    registry = AgentRegistry()

    logical_ids = [
        f"agent-{index:02d}"
        for index in range(1, agent_count + 1)
    ]

    for index, logical_id in enumerate(logical_ids, start=1):
        possible_targets = [
            target
            for target in logical_ids
            if target != logical_id
        ]
        target_count = min(2, len(possible_targets))
        allowed_targets = set(
            rng.sample(possible_targets, k=target_count)
        )

        agent = AgentRecord(
            logical_agent_id=logical_id,
            runtime_agent_id=f"runtime-{index:02d}-001",
            role=rng.choice(ROLES),
            version="1.0",
            permissions=set(PERMISSIONS) | ({"approval:issue"} if approval_fixture else set()),
            allowed_targets=allowed_targets,
            credentials_reference=f"experiment-cred-{index:02d}-001",
        )

        registry.register(agent)
        registry.activate(agent.runtime_agent_id)

    return registry
