from __future__ import annotations

from sentinelagent.analysis import AnalysisEngine
from sentinelagent.cross_batch import CrossBatchAnalyzer


def _approval_event(event_id, issuer, subject, reason="INVALID_SIGNATURE", decision="DENY"):
    return {
        "event_id": event_id,
        "event_type": "APPROVAL_VERIFICATION",
        "timestamp": "2026-12-04T10:00:00+00:00",
        "approval_id": f"approval-{event_id}",
        "issuer_runtime_id": issuer,
        "subject_runtime_id": subject,
        "request_id": f"request-{event_id}",
        "trace_id": f"trace-{event_id}",
        "operation_hash": "a" * 64,
        "decision": decision,
        "decision_reason": reason,
    }


def _analysis_for(*events):
    return AnalysisEngine().analyze(list(events))


def test_gateway_response_is_not_counted_as_independent_reciprocal_interaction():
    result = _analysis_for(
        {
            "event_id": "request-1",
            "event_type": "INTER_AGENT_REQUEST",
            "source_agent": {"runtime_id": "agent-A"},
            "target_agent": {"runtime_id": "agent-B"},
            "action": "SEND_MESSAGE",
            "timestamp": "2026-12-04T10:00:00+00:00",
        },
        {
            "event_id": "request-1:response",
            "event_type": "INTER_AGENT_REQUEST",
            "source_agent": {"runtime_id": "agent-B"},
            "target_agent": {"runtime_id": "agent-A"},
            "action": "RETURN_RESPONSE",
            "timestamp": "2026-12-04T10:00:00+00:00",
        },
    )

    assert result["runtime_target_interactions"] == {"agent-A": {"agent-B": 1}}
    assert result["response_event_count"] == 1
    assert result["collusion_assessment"]["state"] == "NORMAL"


def test_independently_initiated_reverse_request_is_still_counted():
    result = _analysis_for(
        {
            "event_id": "request-1",
            "source_runtime_id": "agent-A",
            "target_runtime_id": "agent-B",
            "action": "SEND_MESSAGE",
        },
        {
            "event_id": "request-2",
            "source_runtime_id": "agent-B",
            "target_runtime_id": "agent-A",
            "action": "SEND_MESSAGE",
        },
    )
    assert result["runtime_target_interactions"] == {
        "agent-A": {"agent-B": 1},
        "agent-B": {"agent-A": 1},
    }


def test_approval_verification_events_are_separate_from_message_graph():
    result = _analysis_for(_approval_event("1", "approver-A", "worker-B"))

    assert result["invalid_events"] == 0
    assert result["runtime_target_interactions"] == {}
    assert result["approval_behavior"]["event_count"] == 1
    assert result["approval_behavior"]["decisions_by_issuer"] == {
        "approver-A": {"ALLOW": 0, "DENY": 1}
    }
    assert result["approval_behavior"]["suspicious_denials_by_issuer"] == {
        "approver-A": 1
    }


def test_expired_approval_is_recorded_but_not_counted_as_security_violation():
    result = _analysis_for(
        _approval_event("expired", "approver-A", "worker-B", reason="EXPIRED")
    )
    behavior = result["approval_behavior"]
    assert behavior["denials_by_reason"] == {"EXPIRED": 1}
    assert behavior["suspicious_denials_by_issuer"] == {}


def test_repeated_security_denials_across_batches_become_suspicious_not_collusion():
    analyzer = CrossBatchAnalyzer()
    analyzer.process_batch(_analysis_for(_approval_event("1", "approver-A", "worker-B")), batch_id="batch-1")
    analyzer.process_batch(_analysis_for(_approval_event("2", "approver-A", "worker-B")), batch_id="batch-2")

    snapshot = analyzer.snapshot()
    assessment = snapshot["approval_coordination_assessment"]
    assert assessment["state"] == "SUSPICIOUS"
    assert assessment["evidence"]["repeated_issuers"] == [
        {"issuer_runtime_id": "approver-A", "denial_count": 2}
    ]
    assert "not proof of malice" in assessment["reasons"][0].lower().replace("_", " ")


def test_multiple_issuers_repeatedly_targeting_same_subject_is_high_risk_not_collusion():
    analyzer = CrossBatchAnalyzer()
    for batch_id, issuer in (
        ("batch-1", "approver-A"),
        ("batch-2", "approver-A"),
        ("batch-3", "approver-C"),
        ("batch-4", "approver-C"),
    ):
        analyzer.process_batch(
            _analysis_for(_approval_event(batch_id, issuer, "worker-B")),
            batch_id=batch_id,
        )

    assessment = analyzer.snapshot()["approval_coordination_assessment"]
    assert assessment["state"] == "HIGH_RISK"
    assert assessment["evidence"]["shared_subject_groups"] == [
        {
            "subject_runtime_id": "worker-B",
            "issuer_runtime_ids": ["approver-A", "approver-C"],
            "denial_counts": {"approver-A": 2, "approver-C": 2},
        }
    ]


def test_single_denial_does_not_raise_repeated_approval_alert():
    analyzer = CrossBatchAnalyzer()
    analyzer.process_batch(_analysis_for(_approval_event("1", "approver-A", "worker-B")))
    assessment = analyzer.snapshot()["approval_coordination_assessment"]
    assert assessment["state"] == "NORMAL"
    assert assessment["reasons"] == []


def test_duplicate_batch_id_does_not_double_count_approval_evidence():
    analyzer = CrossBatchAnalyzer()
    analysis = _analysis_for(_approval_event("1", "approver-A", "worker-B"))
    analyzer.process_batch(analysis, batch_id="batch-1")
    analyzer.process_batch(analysis, batch_id="batch-1")

    snapshot = analyzer.snapshot()
    assert snapshot["approval_behavior"]["event_count"] == 1
    assert snapshot["approval_behavior"]["suspicious_denials_by_issuer"] == {
        "approver-A": 1
    }


def test_ordinary_gateway_reply_does_not_create_reciprocal_collusion_signal():
    events = []
    for index in range(3):
        events.extend([
            {
                "event_id": f"a-b-{index}",
                "source_runtime_id": "agent-A",
                "target_runtime_id": "agent-B",
                "action": "SEND_MESSAGE",
            },
            {
                "event_id": f"b-a-response-{index}",
                "source_runtime_id": "agent-B",
                "target_runtime_id": "agent-A",
                "action": "RETURN_RESPONSE",
            },
        ])
    result = AnalysisEngine().analyze(events)
    assert result["collusion_assessment"]["state"] == "SUSPICIOUS"
    assert result["runtime_target_interactions"] == {"agent-A": {"agent-B": 3}}
