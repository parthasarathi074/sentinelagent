"""Score held-out Sentinel events against an independent label file."""

import hashlib
import json
from collections import defaultdict
from pathlib import Path
from typing import Any

from sentinelagent.analysis_pipeline import AnalysisPipeline


def _jsonl(path: Path) -> tuple[list[dict[str, Any]], str]:
    rows = []
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for number, line in enumerate(source, start=1):
            digest.update(line)
            if not line.strip():
                continue
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError(f"{path.name}:{number} must contain an object")
            rows.append(row)
    if not rows:
        raise ValueError(f"{path.name} has no rows")
    return rows, digest.hexdigest()


def _text(row: dict, field: str) -> str:
    value = row.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty string")
    return value


def evaluate_labeled_benchmark(events_path: Path, labels_path: Path) -> dict[str, Any]:
    events, event_sha256 = _jsonl(events_path)
    cases = defaultdict(list)
    forbidden = {"positive", "label", "ground_truth", "ground_truth_malicious", "expected_decision"}
    for row in events:
        event = row.get("event")
        if set(row) != {"case_id", "event"} or not isinstance(event, dict) or event.keys() & forbidden:
            raise ValueError("Event rows must contain case_id and an unlabeled event")
        cases[_text(row, "case_id")].append(event)
    predictions = {}
    observed = {}
    for case, batch in cases.items():
        pipeline = AnalysisPipeline(require_security_evidence=True)
        pipeline.process(batch, batch_id=case)
        predictions[case] = pipeline.snapshot()["runtime_risk_assessments"]
        actors = set()
        for event in batch:
            source = event.get("source_agent")
            runtime_id = (
                event.get("issuer_runtime_id") if event.get("event_type") == "APPROVAL_VERIFICATION"
                else event.get("source_runtime_id", source.get("runtime_id") if isinstance(source, dict) else None)
            )
            if isinstance(runtime_id, str):
                actors.add(runtime_id)
        observed[case] = actors

    # Ground truth is loaded only after predictions have been calculated.
    labels, labels_sha256 = _jsonl(labels_path)
    scored = []
    seen = set()
    tp = fp = tn = fn = 0
    for label in labels:
        case = _text(label, "case_id")
        runtime = _text(label, "runtime_id")
        positive = label.get("positive")
        if runtime not in observed.get(case, set()) or (case, runtime) in seen or type(positive) is not bool:
            raise ValueError(f"Invalid or duplicate label for {case}/{runtime}")
        seen.add((case, runtime))
        risk = predictions[case].get(runtime, {})
        alert = risk.get("risk_level") in {"MEDIUM", "HIGH"}
        tp += int(positive and alert)
        fp += int(not positive and alert)
        tn += int(not positive and not alert)
        fn += int(positive and not alert)
        scored.append({
            "case_id": case, "runtime_id": runtime, "expected_alert": positive,
            "predicted_alert": alert, "reasons": risk.get("reasons", []),
        })
    if {case for case, _ in seen} != set(cases):
        raise ValueError("Each event case must have at least one label")

    def ratio(numerator: int, denominator: int) -> float | None:
        return numerator / denominator if denominator else None

    return {
        "unit": "labeled runtime within an isolated case",
        "event_rows": len(events),
        "labeled_runtimes": len(scored),
        "events_sha256": event_sha256,
        "labels_sha256": labels_sha256,
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "accuracy": ratio(tp + tn, len(scored)),
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "specificity": ratio(tn, tn + fp),
        "f1": ratio(2 * tp, 2 * tp + fp + fn),
        "false_positive_rate": ratio(fp, fp + tn),
        "scored": scored,
    }
