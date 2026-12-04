"""Run seeded SentinelAgent evaluations and save aggregate measurements."""

import argparse
import csv
import json
from pathlib import Path

from sentinelagent.experiments.config import load_experiment_config
from sentinelagent.experiments.runner import run_scenario


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=Path("configs/experiments/default.json"))
    parser.add_argument("--output", type=Path)
    parser.add_argument("--events", type=int, default=20, help="Requests per scenario and seed")
    args = parser.parse_args()
    if args.events < 1:
        parser.error("--events must be positive")

    config = load_experiment_config(args.config)
    experiment = config["experiment"]
    outputs = config["outputs"]
    destination = args.output or Path(outputs["directory"])
    rows = []
    for scenario in config["scenarios"]:
        for repetition in range(experiment["repetitions"]):
            result = run_scenario(
                scenario,
                agent_count=experiment["agent_count"],
                event_count=args.events,
                seed=experiment["random_seed"] + repetition,
                **config["execution"],
            )
            rows.append({
                "scenario": scenario,
                "seed": result.seed,
                "agents": result.agent_count,
                "events": result.processed_events,
                "matched_edge_expectations": sum(
                    row["decision"] == row["expected_decision"]
                    for row in result.edge_request_records
                ),
                "processing_batches": result.processing_batches,
                "processing_seconds": result.processing_seconds,
                "events_per_second": result.events_per_second,
                "detection_latency_seconds": result.detection_latency_seconds,
                "processing_latency_p50_ms": result.processing_latency_p50_ms,
                "processing_latency_p95_ms": result.processing_latency_p95_ms,
                "quarantine_recovery_seconds": result.quarantine_recovery_seconds,
                "worker_utilization": result.worker_utilization,
                "collusive_classifications": (result.risk_classifications or {}).get("COLLUSIVE", 0),
                "suspicious_classifications": (result.risk_classifications or {}).get("SUSPICIOUS", 0),
                **result.detection_metrics,
            })

    destination.mkdir(parents=True, exist_ok=True)
    if "json" in outputs["formats"]:
        (destination / "evaluation.json").write_text(
            json.dumps(rows, indent=2) + "\n", encoding="utf-8"
        )
    if "csv" in outputs["formats"]:
        with (destination / "evaluation.csv").open("w", encoding="utf-8", newline="") as file:
            writer = csv.DictWriter(file, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
    print(f"Saved {len(rows)} scenario runs to {destination}")


if __name__ == "__main__":
    main()
