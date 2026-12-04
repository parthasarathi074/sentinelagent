"""Build read-only, evidence-verified context manifests for replacements.

The manifest contains only redacted payloads from encrypted interactions whose
request and response were both ALLOWed and whose transport hashes match the
hash-chained audit trail. It never replays an operation or mutates a runtime.
"""
from __future__ import annotations

import hmac
import re
from collections import Counter
from typing import Any

from .interaction_store import InteractionIntegrityError, InteractionStore
from .models import AgentStatus, utc_now
from .persistent_audit import PersistentAuditTrail
from .registry import AgentRegistry


class RecoveryContextError(RuntimeError):
    """Base error for fail-closed recovery context construction."""


class RecoveryContextIntegrityError(RecoveryContextError):
    """Raised when stored interaction or audit evidence is not trustworthy."""


class RecoveryContextLimitError(RecoveryContextError):
    """Raised when an interaction query could be truncated by its limit."""


class VerifiedRecoveryContextBuilder:
    """Construct review-only context from verified interactions involving an old runtime."""

    def __init__(
        self,
        registry: AgentRegistry,
        interaction_store: InteractionStore,
        audit_trail: PersistentAuditTrail,
    ) -> None:
        if not isinstance(registry, AgentRegistry):
            raise TypeError("registry must be an AgentRegistry")
        if not isinstance(interaction_store, InteractionStore):
            raise TypeError("interaction_store must be an InteractionStore")
        if not isinstance(audit_trail, PersistentAuditTrail):
            raise TypeError("audit_trail must be a PersistentAuditTrail")
        self._registry = registry
        self._interaction_store = interaction_store
        self._audit_trail = audit_trail

    def _verify_replacement(self, old_runtime_id: str, replacement_runtime_id: str):
        try:
            old = self._registry.get(old_runtime_id)
            replacement = self._registry.get(replacement_runtime_id)
        except KeyError as exc:
            raise RecoveryContextError("Unknown old or replacement runtime") from exc

        if old.status != AgentStatus.QUARANTINED:
            raise RecoveryContextError("Old runtime must remain QUARANTINED")
        if replacement.status != AgentStatus.ACTIVE:
            raise RecoveryContextError("Replacement runtime must be ACTIVE")
        if old.logical_agent_id != replacement.logical_agent_id:
            raise RecoveryContextError("Old and replacement runtimes must have the same logical identity")
        if old.role != replacement.role:
            raise RecoveryContextError("Replacement runtime role does not match the old runtime")
        if replacement.credentials_reference == old.credentials_reference:
            raise RecoveryContextError("Replacement must use fresh credentials")
        if old.replaced_by != replacement.runtime_agent_id:
            raise RecoveryContextError("Old runtime replacement relationship is inconsistent")
        if replacement.replacement_for != old.runtime_agent_id:
            raise RecoveryContextError("Replacement runtime relationship is inconsistent")
        active = [
            agent for agent in self._registry.all_agents()
            if agent.logical_agent_id == old.logical_agent_id
            and agent.status == AgentStatus.ACTIVE
        ]
        if len(active) != 1 or active[0].runtime_agent_id != replacement.runtime_agent_id:
            raise RecoveryContextError("Replacement must be the unique ACTIVE runtime")
        return old, replacement

    @staticmethod
    def _single_event(events: list[dict[str, Any]], predicate) -> dict[str, Any] | None:
        matches = [event for event in events if predicate(event)]
        return matches[0] if len(matches) == 1 else None

    @staticmethod
    def _matches_edge_event(
        event: dict[str, Any],
        *,
        request_id: str,
        trace_id: str,
        edge_id: str,
        source_runtime_id: str,
        target_runtime_id: str,
        payload_hash: str,
        action: str | None = None,
    ) -> bool:
        if event.get("event_type") != "EDGE_AUTHORIZATION":
            return False
        if event.get("request_id") != request_id:
            return False
        if event.get("trace_id") != trace_id or event.get("edge_id") != edge_id:
            return False
        if event.get("source_runtime_id") != source_runtime_id:
            return False
        if event.get("target_runtime_id") != target_runtime_id:
            return False
        if event.get("decision") != "ALLOW":
            return False
        if action is not None and event.get("action") != action:
            return False
        stored_hash = event.get("payload_hash")
        return isinstance(stored_hash, str) and hmac.compare_digest(stored_hash, payload_hash)

    def build(
        self,
        old_runtime_id: str,
        replacement_runtime_id: str,
        *,
        limit: int = 1000,
    ) -> dict[str, Any]:
        """Return a verified, redacted, review-only context manifest.

        The method is read-only. It fails closed on tampered interaction data or
        a broken audit chain. Legacy rows without transport-hash evidence and
        incomplete/denied interactions are excluded.
        """
        if not isinstance(old_runtime_id, str) or not old_runtime_id.strip():
            raise ValueError("old_runtime_id must be a non-empty string")
        if not isinstance(replacement_runtime_id, str) or not replacement_runtime_id.strip():
            raise ValueError("replacement_runtime_id must be a non-empty string")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("limit must be an integer between 1 and 1000")

        old, replacement = self._verify_replacement(old_runtime_id, replacement_runtime_id)

        outgoing = self._interaction_store.list_interactions(
            source_runtime_id=old_runtime_id, limit=limit
        )
        incoming = self._interaction_store.list_interactions(
            target_runtime_id=old_runtime_id, limit=limit
        )
        if len(outgoing) == limit or len(incoming) == limit:
            raise RecoveryContextLimitError(
                "Interaction history reached the query limit; refusing to create an incomplete manifest"
            )

        by_request_id: dict[str, dict[str, Any]] = {}
        for item in outgoing + incoming:
            by_request_id[item["request_id"]] = item
        metadata_items = sorted(
            by_request_id.values(), key=lambda item: (item["created_at"], item["request_id"])
        )

        audit_request_ids = []
        for item in metadata_items:
            audit_request_ids.extend((item["request_id"], f"{item['request_id']}:response"))
        audit_events = self._audit_trail.list_for_request_ids(audit_request_ids)
        events_by_request: dict[str, list[dict[str, Any]]] = {}
        for event in audit_events:
            request_id = event.get("request_id")
            if isinstance(request_id, str):
                events_by_request.setdefault(request_id, []).append(event)

        verified_contexts: list[dict[str, Any]] = []
        excluded = Counter()

        for metadata in metadata_items:
            request_id = metadata["request_id"]
            request_transport_hash = metadata.get("request_transport_hash")
            response_transport_hash = metadata.get("response_transport_hash")
            if not request_transport_hash or not response_transport_hash:
                excluded["missing_transport_hash_or_response"] += 1
                continue
            if (
                not isinstance(request_transport_hash, str)
                or re.fullmatch(r"[0-9a-f]{64}", request_transport_hash) is None
                or not isinstance(response_transport_hash, str)
                or re.fullmatch(r"[0-9a-f]{64}", response_transport_hash) is None
            ):
                raise RecoveryContextIntegrityError("Stored transport hash is malformed")

            # Authenticate the encrypted record before deciding whether it is
            # eligible. This detects altered transport hashes even when that
            # alteration would otherwise make the audit comparison fail.
            try:
                interaction = self._interaction_store.get_interaction(request_id)
            except (KeyError, ValueError, InteractionIntegrityError) as exc:
                raise RecoveryContextIntegrityError(
                    f"interaction integrity verification failed for {request_id}"
                ) from exc

            if (
                interaction.get("request_transport_hash") != request_transport_hash
                or interaction.get("response_transport_hash") != response_transport_hash
                or interaction.get("request_payload") is None
                or interaction.get("response_payload") is None
            ):
                raise RecoveryContextIntegrityError(
                    f"Stored interaction evidence changed for {request_id}"
                )

            request_events = events_by_request.get(request_id, [])
            response_events = events_by_request.get(f"{request_id}:response", [])
            source_id = metadata["source_runtime_id"]
            target_id = metadata["target_runtime_id"]
            trace_id = metadata["trace_id"]
            edge_id = metadata["edge_id"]

            request_edge_events = [
                event for event in request_events
                if event.get("event_type") == "EDGE_AUTHORIZATION"
            ]
            response_edge_events = [
                event for event in response_events
                if event.get("event_type") == "EDGE_AUTHORIZATION"
            ]
            request_event = None
            response_event = None
            if len(request_edge_events) == 1:
                candidate = request_edge_events[0]
                if self._matches_edge_event(
                    candidate,
                    request_id=request_id,
                    trace_id=trace_id,
                    edge_id=edge_id,
                    source_runtime_id=source_id,
                    target_runtime_id=target_id,
                    payload_hash=request_transport_hash,
                ):
                    request_event = candidate
            if len(response_edge_events) == 1:
                candidate = response_edge_events[0]
                if self._matches_edge_event(
                    candidate,
                    request_id=f"{request_id}:response",
                    trace_id=trace_id,
                    edge_id=edge_id,
                    source_runtime_id=target_id,
                    target_runtime_id=source_id,
                    payload_hash=response_transport_hash,
                    action="RETURN_RESPONSE",
                ):
                    response_event = candidate
            if request_event is None or response_event is None:
                excluded["missing_or_non_allowed_authorization_evidence"] += 1
                continue

            approval_evidence = None
            if request_event.get("action") == "EXECUTE_APPROVED_OPERATION":
                approval_events = [
                    event for event in request_events
                    if event.get("event_type") == "APPROVAL_VERIFICATION"
                ]
                if len(approval_events) != 1:
                    excluded["missing_or_ambiguous_approval_evidence"] += 1
                    continue
                proof = approval_events[0]
                if not (
                    proof.get("request_id") == request_id
                    and proof.get("trace_id") == trace_id
                    and proof.get("issuer_runtime_id") == source_id
                    and proof.get("subject_runtime_id") == target_id
                    and proof.get("decision") == "ALLOW"
                    and proof.get("operation_hash") == request_transport_hash
                    and isinstance(proof.get("approval_id"), str)
                    and bool(proof["approval_id"].strip())
                ):
                    excluded["missing_or_ambiguous_approval_evidence"] += 1
                    continue
                approval_evidence = {
                    "approval_id": proof["approval_id"],
                    "operation_hash": proof["operation_hash"],
                    "audit_id": proof["audit_id"],
                    "event_hash": proof["event_hash"],
                }

            verified_contexts.append({
                "request_id": request_id,
                "trace_id": trace_id,
                "edge_id": edge_id,
                "source_runtime_id": source_id,
                "target_runtime_id": target_id,
                "action": request_event.get("action"),
                "requested_permission": request_event.get("requested_permission"),
                "created_at": metadata["created_at"],
                "request_payload": interaction["request_payload"],
                "response_payload": interaction["response_payload"],
                "request_transport_hash": request_transport_hash,
                "response_transport_hash": response_transport_hash,
                "request_audit": {
                    "audit_id": request_event["audit_id"],
                    "event_hash": request_event["event_hash"],
                },
                "response_audit": {
                    "audit_id": response_event["audit_id"],
                    "event_hash": response_event["event_hash"],
                },
                "approval_evidence": approval_evidence,
            })

        return {
            "schema_version": "1.0",
            "manifest_type": "VERIFIED_RECOVERY_CONTEXT",
            "restoration_mode": "REVIEW_ONLY_NOT_EXECUTED",
            "evidence_status": "VERIFIED",
            "created_at": utc_now(),
            "logical_agent_id": old.logical_agent_id,
            "old_runtime_id": old.runtime_agent_id,
            "replacement_runtime_id": replacement.runtime_agent_id,
            "old_runtime_role": old.role,
            "replacement_runtime_role": replacement.role,
            "context_count": len(verified_contexts),
            "contexts": verified_contexts,
            "excluded_interaction_count": sum(excluded.values()),
            "exclusion_reasons": dict(excluded),
            "automatic_replay": False,
        }
