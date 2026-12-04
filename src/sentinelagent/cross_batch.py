import hashlib
import json
from typing import Any

from sentinelagent.interaction_graph import InteractionGraph
from sentinelagent.data_lineage import DataLineage


# APPROVAL_BEHAVIOR_CROSS_BATCH_V1
class CrossBatchAnalyzer:
    """Accumulate runtime interaction evidence across completed batches."""

    def __init__(self, *, require_security_evidence: bool = False) -> None:
        self._require_security_evidence = require_security_evidence
        self._authorization_denials: dict[str, int] = {}
        self._lineage = DataLineage()
        self._interaction_counts: dict[str, dict[str, int]] = {}
        self._batches_processed = 0
        self._processed_batch_ids: set[str] = set()
        self._processed_batch_fingerprints: dict[str, str] = {}
        self._response_event_count = 0
        self._approval_event_count = 0
        self._approval_decisions_by_issuer: dict[str, dict[str, int]] = {}
        self._approval_denials_by_reason: dict[str, int] = {}
        self._suspicious_denials_by_issuer: dict[str, int] = {}
        self._suspicious_denials_by_issuer_subject: dict[str, dict[str, int]] = {}

    def _fingerprint(self, analysis_result: dict[str, Any]) -> str:
        """Create a stable fingerprint of a batch analysis result."""
        serialized = json.dumps(
            analysis_result,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()

    def _merge_approval_behavior(self, behavior: Any) -> None:
        """Accumulate verifier-produced approval evidence across batches."""
        if not isinstance(behavior, dict):
            return
        event_count = behavior.get("event_count", 0)
        if isinstance(event_count, int) and not isinstance(event_count, bool) and event_count >= 0:
            self._approval_event_count += event_count

        decisions = behavior.get("decisions_by_issuer", {})
        if isinstance(decisions, dict):
            for issuer_id, counts in decisions.items():
                if not isinstance(issuer_id, str) or not issuer_id.strip() or not isinstance(counts, dict):
                    continue
                target = self._approval_decisions_by_issuer.setdefault(issuer_id, {"ALLOW": 0, "DENY": 0})
                for decision in ("ALLOW", "DENY"):
                    count = counts.get(decision, 0)
                    if isinstance(count, int) and not isinstance(count, bool) and count >= 0:
                        target[decision] += count

        denials_by_reason = behavior.get("denials_by_reason", {})
        if isinstance(denials_by_reason, dict):
            for reason, count in denials_by_reason.items():
                if isinstance(reason, str) and reason.strip() and isinstance(count, int) and not isinstance(count, bool) and count >= 0:
                    self._approval_denials_by_reason[reason] = self._approval_denials_by_reason.get(reason, 0) + count

        suspicious = behavior.get("suspicious_denials_by_issuer", {})
        if isinstance(suspicious, dict):
            for issuer_id, count in suspicious.items():
                if isinstance(issuer_id, str) and issuer_id.strip() and isinstance(count, int) and not isinstance(count, bool) and count >= 0:
                    self._suspicious_denials_by_issuer[issuer_id] = self._suspicious_denials_by_issuer.get(issuer_id, 0) + count

        by_subject = behavior.get("suspicious_denials_by_issuer_subject", {})
        if isinstance(by_subject, dict):
            for issuer_id, subjects in by_subject.items():
                if not isinstance(issuer_id, str) or not issuer_id.strip() or not isinstance(subjects, dict):
                    continue
                target_subjects = self._suspicious_denials_by_issuer_subject.setdefault(issuer_id, {})
                for subject_id, count in subjects.items():
                    if isinstance(subject_id, str) and subject_id.strip() and isinstance(count, int) and not isinstance(count, bool) and count >= 0:
                        target_subjects[subject_id] = target_subjects.get(subject_id, 0) + count

    def _approval_coordination_assessment(self) -> dict[str, Any]:
        """Describe repeated invalid approvals without asserting collusion as fact."""
        repeated_issuers = [
            {"issuer_runtime_id": issuer_id, "denial_count": count}
            for issuer_id, count in sorted(self._suspicious_denials_by_issuer.items())
            if count >= 2
        ]
        subject_issuers: dict[str, dict[str, int]] = {}
        for issuer_id, subjects in self._suspicious_denials_by_issuer_subject.items():
            for subject_id, count in subjects.items():
                if count >= 2:
                    subject_issuers.setdefault(subject_id, {})[issuer_id] = count
        shared_subject_groups = [
            {
                "subject_runtime_id": subject_id,
                "issuer_runtime_ids": sorted(issuers),
                "denial_counts": {issuer: issuers[issuer] for issuer in sorted(issuers)},
            }
            for subject_id, issuers in sorted(subject_issuers.items())
            if len(issuers) >= 2
        ]

        reasons: list[str] = []
        if repeated_issuers:
            reasons.append("REPEATED_APPROVAL_SECURITY_DENIALS_OBSERVED_NOT_PROOF_OF_MALICE")
        if shared_subject_groups:
            reasons.append("MULTIPLE_ISSUERS_REPEATEDLY_TARGETED_SHARED_SUBJECT_WITH_DENIED_APPROVALS")

        if shared_subject_groups:
            state = "HIGH_RISK"
        elif repeated_issuers:
            state = "SUSPICIOUS"
        else:
            state = "NORMAL"
        return {
            "state": state,
            "reasons": reasons,
            "evidence": {
                "repeated_issuers": repeated_issuers,
                "shared_subject_groups": shared_subject_groups,
                "denials_by_reason": dict(sorted(self._approval_denials_by_reason.items())),
            },
        }

    def process_batch(
        self,
        analysis_result: dict[str, Any],
        batch_id: str | None = None,
    ) -> None:
        """Add interaction evidence from one batch analysis result."""
        if batch_id is not None:
            if not isinstance(batch_id, str) or not batch_id.strip():
                raise ValueError("batch_id must be a non-empty string")
            fingerprint = self._fingerprint(analysis_result)
            if batch_id in self._processed_batch_ids:
                previous_fingerprint = (
                    self._processed_batch_fingerprints[batch_id]
                )
                if fingerprint != previous_fingerprint:
                    raise ValueError(
                        f"batch_id '{batch_id}' was reused with different content"
                    )
                return

        response_count = analysis_result.get("response_event_count", 0)
        if isinstance(response_count, int) and not isinstance(response_count, bool) and response_count >= 0:
            self._response_event_count += response_count
        self._merge_approval_behavior(analysis_result.get("approval_behavior"))

        interactions = analysis_result.get("runtime_target_interactions", {})
        pending_updates: list[tuple[str, str, int]] = []

        if isinstance(interactions, dict):
            for source_runtime_id, targets in interactions.items():
                if (
                    not isinstance(source_runtime_id, str)
                    or not source_runtime_id.strip()
                ):
                    continue

                if not isinstance(targets, dict):
                    continue

                for target_runtime_id, count in targets.items():
                    if (
                        not isinstance(target_runtime_id, str)
                        or not target_runtime_id.strip()
                    ):
                        continue

                    if (
                        isinstance(count, bool)
                        or not isinstance(count, int)
                        or count < 0
                    ):
                        continue

                    pending_updates.append(
                        (source_runtime_id, target_runtime_id, count)
                    )

        staged_counts = type(self._interaction_counts)()
        staged_counts.update(
            (source_runtime_id, dict(targets))
            for source_runtime_id, targets in self._interaction_counts.items()
        )
        for source_runtime_id, target_runtime_id, count in pending_updates:
            source_counts = staged_counts.setdefault(source_runtime_id, {})
            source_counts[target_runtime_id] = (
                source_counts.get(target_runtime_id, 0) + count
            )

        self._interaction_counts = staged_counts
        for operation in analysis_result.get("data_operations", ()):
            self._lineage.record(operation)
        authorization_denials = analysis_result.get("authorization_denials")
        if isinstance(authorization_denials, dict):
            for runtime_id, count in authorization_denials.items():
                if isinstance(runtime_id, str) and type(count) is int and count > 0:
                    self._authorization_denials[runtime_id] = (
                        self._authorization_denials.get(runtime_id, 0) + count
                    )
        self._batches_processed += 1
        if batch_id is not None:
            self._processed_batch_ids.add(batch_id)
            self._processed_batch_fingerprints[batch_id] = fingerprint

    def snapshot(self) -> dict[str, Any]:
        """Return accumulated interaction evidence and risk assessments."""
        interaction_counts = {
            source: dict(targets)
            for source, targets in self._interaction_counts.items()
        }
        repeated_interactions = {
            source: {
                target: count
                for target, count in targets.items()
                if count > 1
            }
            for source, targets in interaction_counts.items()
        }
        repeated_interactions = {
            source: targets
            for source, targets in repeated_interactions.items()
            if targets
        }
        target_sources: dict[str, dict[str, int]] = {}
        for source_runtime_id, targets in interaction_counts.items():
            for target_runtime_id, count in targets.items():
                if count > 1:
                    sources = target_sources.setdefault(target_runtime_id, {})
                    sources[source_runtime_id] = count

        shared_target_interactions = {
            target_runtime_id: source_interactions
            for target_runtime_id, source_interactions in target_sources.items()
            if len(source_interactions) > 1
        }

        runtime_risk_assessments: dict[str, dict[str, Any]] = {}
        for source_runtime_id in interaction_counts:
            risk_score = 0
            reasons: list[str] = []

            if repeated_interactions.get(source_runtime_id):
                risk_score += 20
                reasons.append("REPEATED_TARGET_INTERACTIONS")

            has_shared_target = any(
                source_runtime_id in source_interactions
                for source_interactions in shared_target_interactions.values()
            )
            if has_shared_target:
                risk_score += 30
                reasons.append("SHARED_TARGET_INTERACTIONS")

            if risk_score >= 50:
                risk_level = "HIGH"
            elif risk_score >= 20:
                risk_level = "MEDIUM"
            else:
                risk_level = "LOW"

            runtime_risk_assessments[source_runtime_id] = {
                "risk_score": risk_score,
                "risk_level": risk_level,
                "reasons": reasons,
            }

        interaction_graph = InteractionGraph(interaction_counts)

        result = {
            "batches_processed": self._batches_processed,
            "runtime_target_interactions": interaction_counts,
            "repeated_runtime_interactions": repeated_interactions,
            "shared_target_interactions": shared_target_interactions,
            "interaction_graph": interaction_graph.snapshot(),
            "runtime_risk_assessments": runtime_risk_assessments,
        }
        if self._response_event_count:
            result["response_event_count"] = self._response_event_count
        if self._authorization_denials:
            result["authorization_denials"] = dict(self._authorization_denials)
        lineage = self._lineage.snapshot()
        if lineage["operations"]:
            result["data_lineage"] = lineage
        if self._approval_event_count:
            result["approval_behavior"] = {
                "event_count": self._approval_event_count,
                "decisions_by_issuer": {
                    issuer: dict(counts)
                    for issuer, counts in sorted(self._approval_decisions_by_issuer.items())
                },
                "denials_by_reason": dict(sorted(self._approval_denials_by_reason.items())),
                "suspicious_denials_by_issuer": dict(sorted(self._suspicious_denials_by_issuer.items())),
                "suspicious_denials_by_issuer_subject": {
                    issuer: dict(sorted(subjects.items()))
                    for issuer, subjects in sorted(self._suspicious_denials_by_issuer_subject.items())
                },
            }
            result["approval_coordination_assessment"] = self._approval_coordination_assessment()
        if self._require_security_evidence:
            result["graph_risk_assessments"] = runtime_risk_assessments
            assessments = {}
            for runtime_id in sorted(
                interaction_counts.keys()
                | self._authorization_denials.keys()
                | self._suspicious_denials_by_issuer.keys()
            ):
                reasons = []
                if self._authorization_denials.get(runtime_id, 0):
                    reasons.append("EDGE_PERMISSION_OR_TARGET_DENIED")
                if self._suspicious_denials_by_issuer.get(runtime_id, 0) >= 2:
                    reasons.append("REPEATED_APPROVAL_SECURITY_DENIALS")
                assessments[runtime_id] = {
                    "risk_score": 20 if reasons else 0,
                    "risk_level": "MEDIUM" if reasons else "LOW",
                    "reasons": reasons,
                }
            result["runtime_risk_assessments"] = assessments
        return result
