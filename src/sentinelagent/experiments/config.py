import json
from pathlib import Path
from typing import Any

from sentinelagent.experiments.scenarios import ScenarioId


def load_experiment_config(
    path: str | Path,
) -> dict[str, Any]:
    """Load and validate an experiment configuration."""
    config_path = Path(path)

    with config_path.open("r", encoding="utf-8") as file:
        config = json.load(file)

    if not isinstance(config, dict):
        raise ValueError("Experiment configuration must be a JSON object")

    experiment = config.get("experiment")
    execution = config.get("execution")
    outputs = config.get("outputs")
    scenarios = config.get("scenarios")

    if not all(isinstance(section, dict) for section in (
        experiment, execution, outputs
    )):
        raise ValueError("experiment, execution, and outputs must be objects")

    agent_count = experiment.get("agent_count")
    if type(agent_count) is not int or not 5 <= agent_count <= 10:
        raise ValueError("agent_count must be an integer between 5 and 10")

    repetitions = experiment.get("repetitions")
    if type(repetitions) is not int or repetitions < 1:
        raise ValueError("repetitions must be a positive integer")

    seed = experiment.get("random_seed")
    if type(seed) is not int or seed < 0:
        raise ValueError("random_seed must be a non-negative integer")

    if not isinstance(scenarios, list) or not scenarios:
        raise ValueError("scenarios must be a non-empty list")

    valid_scenarios = {scenario.value for scenario in ScenarioId}
    if any(
        not isinstance(scenario, str) or scenario not in valid_scenarios
        for scenario in scenarios
    ):
        raise ValueError("scenarios contains an unknown scenario ID")

    batch_size = execution.get("batch_size")
    if type(batch_size) is not int or batch_size < 1:
        raise ValueError("batch_size must be a positive integer")

    max_wait = execution.get("max_wait_seconds")
    if (
        isinstance(max_wait, bool)
        or not isinstance(max_wait, (int, float))
        or max_wait <= 0
    ):
        raise ValueError("max_wait_seconds must be positive")

    formats = outputs.get("formats")
    if (
        not isinstance(formats, list)
        or not formats
        or any(fmt not in ("csv", "json") for fmt in formats)
    ):
        raise ValueError("formats must contain csv and/or json")

    if type(outputs.get("charts")) is not bool:
        raise ValueError("charts must be a boolean")

    directory = outputs.get("directory")
    if not isinstance(directory, str) or not directory.strip():
        raise ValueError("outputs.directory must be a non-empty string")

    return config
