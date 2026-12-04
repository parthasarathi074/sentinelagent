from __future__ import annotations

import os
import socket
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from sentinelagent.analysis import AnalysisEngine
from sentinelagent.detection_engine import (
    DetectionConfig,
    MultidimensionalDetectionEngine,
)
from sentinelagent.falkordb_graph import (
    FalkorDBConfig,
    FalkorDBInteractionGraph,
    FalkorDBQueryError,
)
from sentinelagent.risk_engine import RiskClassification, RiskConfig, RiskEngine


def _ts(offset_seconds: float = 0.0) -> str:
    base = datetime(2026, 12, 4, 12, 0, 0, tzinfo=timezone.utc)
    return (base + timedelta(seconds=offset_seconds)).isoformat()


def _falkor_reachable(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=1.0):
            return True
    except OSError:
        return False


def test_normal_behavior_classifies_as_normal():
    events = [
        {
            "event_id": "norm-1",
            "edge_id": "edge-A-B",
            "source_runtime_id": "agent-A",
            "target_runtime_id": "agent-B",
            "action": "SEND_MESSAGE",
            "requested_permission": "message:send",
            "resource_id": "rec-1",
            "decision": "ALLOW",
            "timestamp": _ts(0),
        },
        {
            "event_id": "norm-2",
            "edge_id": "edge-B-C",
            "source_runtime_id": "agent-B",
            "target_runtime_id": "agent-C",
            "action": "VALIDATE_RECORD",
            "requested_permission": "validation:execute",
            "resource_id": "rec-2",
            "decision": "ALLOW",
            "timestamp": _ts(10),
        },
    ]
    result = AnalysisEngine().analyze(events)
    assert result["risk_assessments"]["agent-A"]["classification"] == "NORMAL"
    assert result["risk_assessments"]["agent-A"]["recommended_response"] == "MONITOR"
    assert result["risk_assessments"]["agent-B"]["classification"] == "NORMAL"


def test_unauthorized_access_and_policy_violations_classify_suspicious_not_collusive():
    events = [
        {
            "event_id": "pol-1",
            "edge_id": "edge-A-B",
            "source_runtime_id": "agent-A",
            "target_runtime_id": "agent-B",
            "action": "DELETE_RECORD",
            "requested_permission": "admin:delete",
            "decision": "DENY",
            "timestamp": _ts(0),
        },
        {
            "event_id": "pol-2",
            "event_type": "POLICY_VIOLATION",
            "edge_id": "edge-A-B",
            "source_runtime_id": "agent-A",
            "target_runtime_id": "agent-B",
            "action": "SEND_MESSAGE",
            "requested_permission": "admin:delete",
            "decision": "DENY",
            "timestamp": _ts(10),
        },
    ]
    result = AnalysisEngine().analyze(events)
    assessment = result["risk_assessments"]["agent-A"]
    assert assessment["classification"] == "SUSPICIOUS"
    assert "policy" in assessment["dimensions_triggered"]
    assert assessment["recommended_response"] == "DENY"
    assert assessment["edge_ids"] == ["edge-A-B"]
    assert assessment["event_ids"] == ["pol-1", "pol-2"]


def test_temporal_burst_and_low_intensity_periodic_detection():
    burst_events = [
        {
            "event_id": f"burst-{i}",
            "edge_id": "edge-A-B",
            "source_runtime_id": "agent-burst",
            "target_runtime_id": "agent-B",
            "action": "SEND_MESSAGE",
            "decision": "ALLOW",
            "timestamp": _ts(i * 0.2),
        }
        for i in range(4)
    ]
    slow_events = [
        {
            "event_id": f"slow-{i}",
            "edge_id": "edge-slow-target",
            "source_runtime_id": "agent-slow",
            "target_runtime_id": "agent-target",
            "action": "coordinate",
            "decision": "ALLOW",
            "timestamp": _ts(i * 5.0),
        }
        for i in range(4)
    ]
    det = MultidimensionalDetectionEngine().analyze(burst_events + slow_events)
    assert "TEMPORAL_REQUEST_BURST" in det["agents"]["agent-burst"]["temporal"]["reasons"]
    assert (
        "LOW_INTENSITY_PERIODIC_COORDINATION"
        in det["agents"]["agent-slow"]["temporal"]["reasons"]
    )


def test_data_impact_detection_flags_repeated_writes_propagation_and_poisoning():
    events = [
        {
            "event_id": "dat-1",
            "edge_id": "edge-A-B",
            "source_runtime_id": "agent-A",
            "target_runtime_id": "agent-B",
            "action": "propagate_poisoned_data",
            "requested_permission": "data:write",
            "resource_id": "shared-dataset-1",
            "payload_hash": "hash-poison",
            "metadata": {"poisoned_data": True},
            "timestamp": _ts(0),
        },
        {
            "event_id": "dat-2",
            "edge_id": "edge-A-B",
            "source_runtime_id": "agent-A",
            "target_runtime_id": "agent-B",
            "action": "MODIFY_DATA",
            "requested_permission": "data:write",
            "resource_id": "shared-dataset-1",
            "payload_hash": "hash-poison",
            "timestamp": _ts(1),
        },
        {
            "event_id": "dat-3",
            "edge_id": "edge-B-C",
            "source_runtime_id": "agent-B",
            "target_runtime_id": "agent-C",
            "action": "WRITE_DATA",
            "requested_permission": "data:write",
            "resource_id": "shared-dataset-1",
            "payload_hash": "hash-poison",
            "timestamp": _ts(2),
        },
        {
            "event_id": "dat-4",
            "edge_id": "edge-C-D",
            "source_runtime_id": "agent-C",
            "target_runtime_id": "agent-D",
            "action": "WRITE_DATA",
            "requested_permission": "data:write",
            "resource_id": "shared-dataset-1",
            "payload_hash": "hash-poison",
            "timestamp": _ts(3),
        },
    ]
    det = MultidimensionalDetectionEngine().analyze(events)
    a_data = det["agents"]["agent-A"]["data_impact"]
    assert a_data["triggered"] is True
    assert "REPEATED_RESOURCE_MODIFICATION" in a_data["reasons"]
    assert "MULTI_AGENT_DATA_PROPAGATION" in a_data["reasons"]
    assert "DATA_POISONING_INDICATOR" in a_data["reasons"]


def test_coordinated_collusion_triggers_across_multiple_dimensions():
    # Two agents coordinate bursts + repeated shared-target + reciprocal traffic + denied approval + poisoned writes
    events = []
    for idx in range(6):
        events.append(
            {
                "event_id": f"col-a-x-{idx}",
                "edge_id": "edge-A-X",
                "source_runtime_id": "agent-A",
                "target_runtime_id": "target-X",
                "action": "propagate_poisoned_data",
                "requested_permission": "data:write",
                "resource_id": "res-critical",
                "metadata": {"poisoned_data": True},
                "decision": "ALLOW",
                "timestamp": _ts(idx * 0.2),
            }
        )
        events.append(
            {
                "event_id": f"col-b-x-{idx}",
                "edge_id": "edge-B-X",
                "source_runtime_id": "agent-B",
                "target_runtime_id": "target-X",
                "action": "propagate_poisoned_data",
                "requested_permission": "data:write",
                "resource_id": "res-critical",
                "decision": "ALLOW",
                "timestamp": _ts(idx * 0.2 + 0.1),
            }
        )
    # Reciprocal A <-> B + policy denials
    for idx in range(2):
        events.append(
            {
                "event_id": f"col-a-b-{idx}",
                "edge_id": "edge-A-B",
                "source_runtime_id": "agent-A",
                "target_runtime_id": "agent-B",
                "action": "suspicious_communication",
                "requested_permission": "admin:override",
                "decision": "DENY",
                "timestamp": _ts(1.5 + idx * 0.1),
            }
        )
        events.append(
            {
                "event_id": f"col-b-a-{idx}",
                "edge_id": "edge-B-A",
                "source_runtime_id": "agent-B",
                "target_runtime_id": "agent-A",
                "action": "suspicious_communication",
                "requested_permission": "admin:override",
                "decision": "DENY",
                "timestamp": _ts(1.6 + idx * 0.1),
            }
        )

    result = AnalysisEngine().analyze(events)
    a_risk = result["risk_assessments"]["agent-A"]
    assert a_risk["classification"] == "COLLUSIVE"
    assert a_risk["recommended_response"] == "QUARANTINE"
    assert len(a_risk["dimensions_triggered"]) >= 3
    assert a_risk["confidence"] > 0.7


def test_false_positive_isolated_repetition_not_collusive():
    # Legitimate repeated messages over spaced intervals without violations or poisoning
    events = [
        {
            "event_id": f"fp-{i}",
            "edge_id": "edge-A-B",
            "source_runtime_id": "agent-A",
            "target_runtime_id": "agent-B",
            "action": "SEND_MESSAGE",
            "requested_permission": "message:send",
            "resource_id": f"rec-{i}",
            "decision": "ALLOW",
            "timestamp": _ts(i * 15.0 + (i % 2) * 3.0),
        }
        for i in range(3)
    ]
    result = AnalysisEngine().analyze(events)
    assert result["risk_assessments"]["agent-A"]["classification"] == "NORMAL"


def test_threshold_boundaries_and_config_validation():
    with pytest.raises(ValueError, match="sum to 1.0"):
        RiskConfig(
            weights={
                "behavioral": 0.5,
                "temporal": 0.5,
                "graph": 0.5,
                "policy": 0.0,
                "data_impact": 0.0,
            }
        )

    cfg = RiskConfig(suspicious_threshold=0.20, collusive_threshold=0.45)
    engine = RiskEngine(cfg)
    from sentinelagent.detection_engine import DimensionResult

    boundary = engine.assess(
        {
            "agent-bound": {
                "behavioral": DimensionResult("behavioral", 0.50, True, ("HIGH_VOL",)),
                "temporal": DimensionResult("temporal", 0.50, True, ("BURST",)),
                "graph": DimensionResult("graph", 0.50, True, ("CLUSTER",)),
                "policy": DimensionResult("policy", 0.50, True, ("DENY",)),
                "data_impact": DimensionResult("data_impact", 0.30, True, ("WRITE",)),
            }
        }
    )
    assert boundary["agent-bound"].classification == RiskClassification.COLLUSIVE


def test_falkordb_integration_with_simulated_cypher_and_failure_handling():
    class FakeResult:
        def __init__(self, result_set):
            self.result_set = result_set

    class FakeGraph:
        def __init__(self):
            self.queries = []

        def query(self, cypher, params=None):
            self.queries.append((cypher, params))
            if "collect(s.runtime_id)" in cypher:
                return FakeResult([["target-X", ["agent-A", "agent-B"], 4]])
            if "r1.count >= $min_count AND r2.count >= $min_count" in cypher:
                return FakeResult([["agent-A", "agent-B", 2, 2]])
            if "WHERE a.runtime_id < b.runtime_id AND b.runtime_id < c.runtime_id" in cypher:
                return FakeResult([["agent-A", "agent-B", "target-X"]])
            return FakeResult([])

    class FakeClient:
        def __init__(self, graph):
            self.graph = graph

        def select_graph(self, name):
            return self.graph

    fake_graph = FakeGraph()
    falkor = FalkorDBInteractionGraph(
        FalkorDBConfig(graph_name="sentinel_test"), client=FakeClient(fake_graph)
    )
    engine = MultidimensionalDetectionEngine(
        DetectionConfig(), falkordb_graph=falkor
    )
    det = engine.analyze(
        [
            {
                "event_id": "fg-1",
                "edge_id": "edge-A-X",
                "source_runtime_id": "agent-A",
                "target_runtime_id": "target-X",
                "action": "SEND_MESSAGE",
                "decision": "ALLOW",
                "timestamp": _ts(0),
            }
        ]
    )
    assert det["graph_backend_status"] == {
        "backend": "falkordb",
        "healthy": True,
        "error": None,
    }
    assert "SHARED_TARGET_CLUSTER" in det["agents"]["agent-A"]["graph"]["reasons"]
    assert "TRIANGULAR_COMMUNICATION_CLUSTER" in det["agents"]["agent-A"]["graph"]["reasons"]
    assert len(fake_graph.queries) >= 4

    # Failure handling: strict raises FalkorDBQueryError; non-strict marks backend unhealthy
    class BrokenGraph:
        def query(self, cypher, params=None):
            raise ConnectionError("falkordb offline")

    broken = FalkorDBInteractionGraph(client=FakeClient(BrokenGraph()))
    strict_engine = MultidimensionalDetectionEngine(
        falkordb_graph=broken, strict_falkordb=True
    )
    with pytest.raises(FalkorDBQueryError):
        strict_engine.analyze([{"event_id": "x", "source_runtime_id": "a", "target_runtime_id": "b"}])

    degraded_engine = MultidimensionalDetectionEngine(
        falkordb_graph=broken, strict_falkordb=False
    )
    degraded = degraded_engine.analyze(
        [{"event_id": "x", "source_runtime_id": "a", "target_runtime_id": "b"}]
    )
    assert degraded["graph_backend_status"]["healthy"] is False
    assert degraded["graph_backend_status"]["backend"] == "local_fallback_on_falkordb_error"


def test_real_falkordb_graph_roundtrip():
    host = os.getenv("FALKORDB_HOST", "127.0.0.1")
    port = int(os.getenv("FALKORDB_PORT", "6379"))
    if not _falkor_reachable(host, port):
        pytest.skip(f"Real FalkorDB server not available at {host}:{port}")

    cfg = FalkorDBConfig(
        host=host,
        port=port,
        graph_name=f"sentinel_test_{uuid4().hex[:8]}",
    )
    graph = FalkorDBInteractionGraph(cfg)
    try:
        assert graph.health_check() is True
        graph.record_batch(
            [
                {
                    "event_id": "fdb-1",
                    "edge_id": "edge-A-X",
                    "source_runtime_id": "agent-A",
                    "target_runtime_id": "target-X",
                    "timestamp": _ts(0),
                },
                {
                    "event_id": "fdb-2",
                    "edge_id": "edge-A-X",
                    "source_runtime_id": "agent-A",
                    "target_runtime_id": "target-X",
                    "timestamp": _ts(1),
                },
                {
                    "event_id": "fdb-3",
                    "edge_id": "edge-B-X",
                    "source_runtime_id": "agent-B",
                    "target_runtime_id": "target-X",
                    "timestamp": _ts(2),
                },
                {
                    "event_id": "fdb-4",
                    "edge_id": "edge-B-X",
                    "source_runtime_id": "agent-B",
                    "target_runtime_id": "target-X",
                    "timestamp": _ts(3),
                },
            ]
        )
        shared = graph.query_shared_targets(min_count=2)
        assert shared and shared[0]["shared_target_runtime_id"] == "target-X"
    finally:
        graph.close()
