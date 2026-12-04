"""Evaluate a labeled benchmark without using its labels as detector inputs."""

import argparse
import json
from pathlib import Path

from sentinelagent.experiments.labeled_benchmark import evaluate_labeled_benchmark


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=Path, required=True)
    parser.add_argument("--labels", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = json.dumps(evaluate_labeled_benchmark(args.events, args.labels), indent=2) + "\n"
    if args.output is None:
        print(report, end="")
    else:
        args.output.write_text(report, encoding="utf-8")


if __name__ == "__main__":
    main()
