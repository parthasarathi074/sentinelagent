"""Explainable weighted risk engine combining the five detection dimensions."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from sentinelagent.detection_engine import DimensionResult
from sentinelagent.models import utc_now


class RiskClassification(str, Enum):
    NORMAL = "NORMAL"
    SUSPICIOUS = "SUSPICIOUS"
    COLLUSIVE = "COLLUSIVE"


@dataclass(frozen=True)
class RiskConfig:
    """Configurable weights and classification thresholds for the RiskEngine."""

    weights: dict[str, float] = field(
        default_factory=lambda: {
            "behavioral": 0.20,
            "temporal": 0.20,
            "graph": 0.20,
            "policy": 0.25,
            "data_impact": 0.15,
        }
    )
    suspicious_threshold: float = 0.25
    collusive_threshold: float = 0.50
    single_dimension_suspicious_threshold: float = 0.45
    min_collusive_dimensions: int = 2

    def __post_init__(self) -> None:
        required = {"behavioral", "temporal", "graph", "policy", "data_impact"}
        if set(self.weights) != required:
            raise ValueError(f"weights must contain exactly {sorted(required)}")
        if any(w < 0 for w in self.weights.values()):
            raise ValueError("dimension weights must be non-negative")
        total = sum(self.weights.values())
        if abs(total - 1.0) > 1e-6:
            raise ValueError(f"dimension weights must sum to 1.0 (got {total})")
        if not 0 < self.suspicious_threshold < self.collusive_threshold <= 1.0:
            raise ValueError(
                "thresholds must satisfy 0 < suspicious_threshold < collusive_threshold <= 1.0"
            )
        if self.min_collusive_dimensions < 2:
            raise ValueError("min_collusive_dimensions must be >= 2")


@dataclass(frozen=True)
class RiskAssessment:
    """Explainable risk decision for one agent."""

    agent_id: str
    edge_ids: tuple[str, ...]
    event_ids: tuple[str, ...]
    dimensions_triggered: tuple[str, ...]
    dimension_scores: dict[str, float]
    dimension_weights: dict[str, float]
    risk_score: float
    confidence: float
    classification: RiskClassification
    evidence: dict[str, Any]
    reasons: tuple[str, ...]
    timestamp: str
    recommended_response: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "edge_ids": list(self.edge_ids),
            "event_ids": list(self.event_ids),
            "dimensions_triggered": list(self.dimensions_triggered),
            "dimension_scores": {
                k: round(v, 4) for k, v in self.dimension_scores.items()
            },
            "dimension_weights": dict(self.dimension_weights),
            "risk_score": round(self.risk_score, 4),
            "risk_score_100": int(round(self.risk_score * 100)),
            "confidence": round(self.confidence, 4),
            "classification": self.classification.value,
            "evidence": dict(self.evidence),
            "reasons": list(self.reasons),
            "timestamp": self.timestamp,
            "recommended_response": self.recommended_response,
        }


class RiskEngine:
    """Combine five detection dimensions into explainable NORMAL/SUSPICIOUS/COLLUSIVE verdicts."""

    def __init__(self, config: RiskConfig | None = None) -> None:
        self.config = config or RiskConfig()

    def assess(
        self,
        dimension_results: dict[str, dict[str, DimensionResult]],
        events: list[dict[str, Any]] | None = None,
        *,
        timestamp: str | None = None,
    ) -> dict[str, RiskAssessment]:
        agent_edges: dict[str, set[str]] = {}
        agent_events: dict[str, list[str]] = {}
        event_timestamps: list[str] = []
        for ev in events or []:
            if not isinstance(ev, dict):
                continue
            ts_val = ev.get("timestamp")
            if isinstance(ts_val, str) and ts_val.strip():
                event_timestamps.append(ts_val)
            src = ev.get("source_runtime_id") or ev.get("issuer_runtime_id")
            if not src and isinstance(ev.get("source_agent"), dict):
                src = ev["source_agent"].get("runtime_id")
            if not isinstance(src, str) or not src.strip():
                continue
            if isinstance(ev.get("edge_id"), str) and ev["edge_id"].strip():
                agent_edges.setdefault(src, set()).add(ev["edge_id"])
            if isinstance(ev.get("event_id"), str) and ev["event_id"].strip():
                agent_events.setdefault(src, []).append(ev["event_id"])

        assessments: dict[str, RiskAssessment] = {}
        if timestamp is not None:
            now = timestamp
        elif event_timestamps:
            now = max(event_timestamps)
        elif events is not None:
            now = "1970-01-01T00:00:00+00:00"
        else:
            now = utc_now()

        for agent_id, dims in sorted(dimension_results.items()):
            dim_scores = {
                name: float(dims[name].score) if name in dims else 0.0
                for name in self.config.weights
            }
            weighted_score = sum(
                self.config.weights[name] * dim_scores[name]
                for name in self.config.weights
            )
            triggered = tuple(
                name
                for name in ("behavioral", "temporal", "graph", "policy", "data_impact")
                if name in dims and dims[name].triggered
            )
            max_dim_score = max(dim_scores.values(), default=0.0)
            has_coordination_signal = "graph" in triggered or "temporal" in triggered

            reasons: list[str] = []
            evidence: dict[str, Any] = {}
            for name in ("behavioral", "temporal", "graph", "policy", "data_impact"):
                if name in dims:
                    reasons.extend(dims[name].reasons)
                    evidence[name] = dims[name].evidence

            if (
                weighted_score >= self.config.collusive_threshold
                and len(triggered) >= self.config.min_collusive_dimensions
                and has_coordination_signal
            ):
                classification = RiskClassification.COLLUSIVE
                recommended = "QUARANTINE"
            elif (
                weighted_score >= self.config.suspicious_threshold
                or max_dim_score >= self.config.single_dimension_suspicious_threshold
            ):
                classification = RiskClassification.SUSPICIOUS
                recommended = (
                    "DENY"
                    if dim_scores.get("policy", 0.0) >= 0.70
                    else "MARK_SUSPICIOUS"
                )
            else:
                classification = RiskClassification.NORMAL
                recommended = "MONITOR"

            if triggered:
                confidence = min(
                    1.0,
                    0.35 + 0.15 * len(triggered) + 0.50 * weighted_score,
                )
            else:
                confidence = max(0.50, 1.0 - weighted_score)

            assessments[agent_id] = RiskAssessment(
                agent_id=agent_id,
                edge_ids=tuple(sorted(agent_edges.get(agent_id, set()))),
                event_ids=tuple(agent_events.get(agent_id, [])),
                dimensions_triggered=triggered,
                dimension_scores=dim_scores,
                dimension_weights=dict(self.config.weights),
                risk_score=weighted_score,
                confidence=confidence,
                classification=classification,
                evidence=evidence,
                reasons=tuple(dict.fromkeys(reasons)),
                timestamp=now,
                recommended_response=recommended,
            )

        return assessments
