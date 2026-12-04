import json
from pathlib import Path

import pytest

from sentinelagent.experiments.labeled_benchmark import evaluate_labeled_benchmark


ROOT = Path(__file__).resolve().parents[1] / "benchmarks" / "staging-v1"


def test_held_out_labels_cannot_change_predictions(tmp_path):
    events, labels = ROOT / "events.jsonl", ROOT / "labels.jsonl"
    original = evaluate_labeled_benchmark(events, labels)
    flipped = tmp_path / "flipped.jsonl"
    rows = [json.loads(line) for line in labels.read_text().splitlines()]
    for row in rows:
        row["positive"] = not row["positive"]
    flipped.write_text("\n".join(map(json.dumps, rows)) + "\n")

    changed = evaluate_labeled_benchmark(events, flipped)
    assert [row["predicted_alert"] for row in original["scored"]] == [
        row["predicted_alert"] for row in changed["scored"]
    ]
    assert original["confusion_matrix"] != changed["confusion_matrix"]
    assert original["events_sha256"] == changed["events_sha256"]
    assert original["labels_sha256"] != changed["labels_sha256"]


def test_rejects_ground_truth_embedded_in_event_rows(tmp_path):
    row = json.loads((ROOT / "events.jsonl").read_text().splitlines()[0])
    row["event"]["ground_truth"] = True
    events = tmp_path / "invalid.jsonl"
    events.write_text(json.dumps(row))
    with pytest.raises(ValueError, match="unlabeled event"):
        evaluate_labeled_benchmark(events, ROOT / "labels.jsonl")
