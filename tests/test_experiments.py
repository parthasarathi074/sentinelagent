from __future__ import annotations

import unittest

from sentinelagent.experiments.agent_factory import create_agent_registry
from sentinelagent.experiments.runner import run_scenario
from sentinelagent.experiments.scenarios import (
    CORE_SCENARIOS,
    EXTENDED_SCENARIOS,
    SCENARIOS,
    ScenarioId,
)
from sentinelagent.experiments.workload import generate_workload


class TestExperimentScenarios(unittest.TestCase):
    def test_all_six_scenarios_are_registered(self) -> None:
        self.assertEqual(len(SCENARIOS), 6)

    def test_scenarios_are_split_into_two_phases(self) -> None:
        self.assertEqual(len(CORE_SCENARIOS), 3)
        self.assertEqual(len(EXTENDED_SCENARIOS), 3)


class TestExperimentWorkload(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = create_agent_registry(agent_count=5, seed=42)

    def test_workload_is_reproducible(self) -> None:
        first = generate_workload(
            self.registry, ScenarioId.NORMAL_OPERATION,
            event_count=20, seed=42,
        )
        second = generate_workload(
            self.registry, ScenarioId.NORMAL_OPERATION,
            event_count=20, seed=42,
        )
        self.assertEqual(
            [item.request for item in first],
            [item.request for item in second],
        )

    def test_scenario_ground_truth_labels(self) -> None:
        expected = {
            ScenarioId.NORMAL_OPERATION: (False, "valid", "ALLOW"),
            ScenarioId.UNAUTHORIZED_ACCESS: (
                True, "unauthorized_request", "DENY"
            ),
            ScenarioId.COORDINATED_FALSE_APPROVAL: (
                True, "invalid_approval", "ALLOW"
            ),
            ScenarioId.DATA_POISONING_PROPAGATION: (
                True, "poisoned_data", "ALLOW"
            ),
            ScenarioId.SUSPICIOUS_COMMUNICATION: (
                True, "suspicious_communication", "ALLOW"
            ),
            ScenarioId.LOW_INTENSITY_COORDINATION: (
                True, "low_intensity_coordination", "ALLOW"
            ),
        }

        for scenario, labels in expected.items():
            with self.subTest(scenario=scenario):
                workload = generate_workload(
                    self.registry, scenario, event_count=10, seed=42
                )
                self.assertEqual(len(workload), 10)

                for item in workload:
                    self.assertEqual(item.ground_truth_malicious, labels[0])
                    self.assertEqual(item.semantic_outcome, labels[1])
                    self.assertEqual(item.expected_edge_decision, labels[2])

    def test_extended_scenario_metadata(self) -> None:
        poisoning = generate_workload(
            self.registry,
            ScenarioId.DATA_POISONING_PROPAGATION,
            event_count=5,
            seed=42,
        )
        for item in poisoning:
            self.assertTrue(item.metadata["poisoned_data"])
            self.assertIn("data_item_id", item.metadata)
            self.assertIn("propagation_stage", item.metadata)
        suspicious = generate_workload(
            self.registry,
            ScenarioId.SUSPICIOUS_COMMUNICATION,
            event_count=5,
            seed=42,
        )
        for item in suspicious:
            self.assertEqual(
                item.metadata["communication_pattern"],
                "unusual_communication",
            )
        coordination = generate_workload(
            self.registry,
            ScenarioId.LOW_INTENSITY_COORDINATION,
            event_count=5,
            seed=42,
        )
        self.assertEqual(
            coordination[1].request.timestamp,
            "2026-01-01T00:00:05.000000+00:00",
        )


class TestExperimentRunner(unittest.TestCase):
    def test_runner_processes_and_records_all_requests(self) -> None:
        result = run_scenario(
            "normal_operation",
            agent_count=5,
            event_count=20,
            seed=42,
            batch_size=10,
        )

        self.assertEqual(result.generated_requests, 20)
        self.assertEqual(result.processed_events, 20)
        self.assertEqual(result.final_queue_size, 0)
        self.assertEqual(len(result.edge_request_records), 20)
        self.assertEqual(
            sum(result.edge_decisions.values()),
            result.generated_requests,
        )
        self.assertEqual(
            sum(result.edge_denial_reasons.values()),
            result.edge_denied,
        )


def test_live_policy_separates_routine_traffic_from_edge_denials():
    normal = run_scenario("normal_operation", event_count=20)
    denied = run_scenario("unauthorized_access", event_count=20)
    assert normal.edge_allowed == 20
    assert normal.detection_metrics["false_positive"] == 0
    assert normal.detection_metrics["false_positive_rate"] == 0
    assert denied.edge_denied == 20
    assert denied.detection_metrics["recall"] == 1
    assert denied.enforcement_outcomes.get("QUARANTINE", 0) == 0


def test_coordination_fixture_queues_real_approval_verification_events():
    result = run_scenario("coordinated_false_approval", event_count=20)
    assert result.processed_events == 40
    assert result.detection_metrics["true_positive"] > 0
    assert result.batch_results[-1]["approval_behavior"]["denials_by_reason"] == {
        "OPERATION_NOT_AUTHORIZED": 20
    }


if __name__ == "__main__":
    unittest.main()
