"""Trusted in-process orchestration for the local two-agent workflow."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from copy import deepcopy
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

from .agent_runtime import AgentExecutor
from .approval_security import Approval, ApprovalDecision, ApprovalSecurityEngine
from .interaction_gateway import InteractionResult
from .models import AgentRecord, AgentStatus, EdgeDecision, utc_now
from .registry import AgentRegistry
from .temporary_agents import TEMPORARY_AGENT_RESPONSE_PERMISSIONS


InteractionSubmitter = Callable[..., InteractionResult]


@dataclass(frozen=True)
class MessageWorkflowResult:
    """Outcome of ingesting and validating one message."""

    ingest_result: dict[str, Any]
    interaction_result: InteractionResult | None

    @property
    def accepted(self) -> bool:
        """Whether both gateway authorization directions allowed the result."""
        interaction = self.interaction_result
        return bool(
            self.ingest_result.get("status") == "INGESTED"
            and interaction is not None
            and interaction.request_result.decision == EdgeDecision.ALLOW
            and interaction.response_result is not None
            and interaction.response_result.decision == EdgeDecision.ALLOW
            and interaction.response_payload is not None
        )

    @property
    def validation_result(self) -> dict[str, Any] | None:
        """Return the validated response only when both checks allowed it."""
        if not self.accepted or self.interaction_result is None:
            return None
        return self.interaction_result.response_payload


@dataclass(frozen=True)
class ApprovedOperationResult:
    """Approval verification plus the optional authorized gateway exchange."""

    approval_decision: ApprovalDecision
    interaction_result: InteractionResult | None

    @property
    def accepted(self) -> bool:
        interaction = self.interaction_result
        return bool(
            self.approval_decision.allowed
            and interaction is not None
            and interaction.request_result.decision == EdgeDecision.ALLOW
            and interaction.response_result is not None
            and interaction.response_result.decision == EdgeDecision.ALLOW
            and interaction.response_payload is not None
        )


class LocalAgentOrchestrator:
    """Run the deterministic ingest -> validator workflow inside the runtime.

    The initial message is a trusted workflow input to the ingest agent. The
    subsequent agent-to-agent handoff always uses the runtime's interaction
    gateway, which checks both directions and persists the exchange.
    """

    def __init__(
        self,
        registry: AgentRegistry,
        executor: AgentExecutor,
        interaction_submitter: InteractionSubmitter,
        *,
        approval_security_engine: ApprovalSecurityEngine | None = None,
        approval_event_sink: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        if not callable(interaction_submitter):
            raise TypeError("interaction_submitter must be callable")
        if approval_security_engine is not None and not isinstance(
            approval_security_engine, ApprovalSecurityEngine
        ):
            raise TypeError("approval_security_engine must be an ApprovalSecurityEngine or None")
        if approval_security_engine is not None and not callable(approval_event_sink):
            raise TypeError("approval_event_sink must be callable when approval verification is enabled")
        if approval_security_engine is None and approval_event_sink is not None:
            raise ValueError("approval_event_sink requires an approval_security_engine")
        self._registry = registry
        self._executor = executor
        self._interaction_submitter = interaction_submitter
        self._approval_security_engine = approval_security_engine
        self._approval_event_sink = approval_event_sink

    def _active_agent_for_role(self, role: str) -> AgentRecord:
        matches = [
            agent
            for agent in self._registry.all_agents()
            if agent.role == role and agent.status == AgentStatus.ACTIVE
        ]
        if len(matches) != 1:
            raise RuntimeError(
                f"Expected exactly one ACTIVE '{role}' agent; found {len(matches)}"
            )
        agent = matches[0]
        if agent.runtime_agent_id not in self._executor.registered_runtime_ids:
            raise RuntimeError(
                f"No execution handler is registered for the '{role}' agent"
            )
        return agent

    def run_message_workflow(
        self,
        message: Any,
        *,
        request_id: str | None = None,
        trace_id: str | None = None,
        edge_id: str | None = None,
        resource_id: str | None = None,
    ) -> MessageWorkflowResult:
        """Ingest a message, then send it to validation through Sentinel."""
        ingest_agent = self._active_agent_for_role("ingest")
        validator_agent = self._active_agent_for_role("validator")

        if hasattr(self._executor, "issue_execution_token") and hasattr(
            self._executor, "execute_authorized"
        ):
            ingress_token = self._executor.issue_execution_token(
                ingest_agent.runtime_agent_id, purpose="trusted_ingress"
            )
            ingest_result = self._executor.execute_authorized(
                ingest_agent.runtime_agent_id,
                {"message": message},
                execution_token=ingress_token,
            )
        else:
            ingest_result = self._executor.execute(
                ingest_agent.runtime_agent_id,
                {"message": message},
            )

        if ingest_result.get("status") != "INGESTED":
            return MessageWorkflowResult(
                ingest_result=ingest_result,
                interaction_result=None,
            )

        permission = TEMPORARY_AGENT_RESPONSE_PERMISSIONS.get(ingest_agent.role)
        if permission is None or permission not in ingest_agent.permissions:
            raise RuntimeError(
                "The ingest agent does not have its configured outbound permission"
            )

        interaction = self._interaction_submitter(
            ingest_agent.runtime_agent_id,
            validator_agent.runtime_agent_id,
            {"message": ingest_result["message"]},
            requested_permission=permission,
            action="SEND_MESSAGE",
            request_id=request_id,
            trace_id=trace_id,
            edge_id=edge_id,
            resource_id=resource_id,
        )
        return MessageWorkflowResult(
            ingest_result=ingest_result,
            interaction_result=interaction,
        )

    def run_approved_operation(
        self,
        approval: Approval,
        operation: Mapping[str, Any],
        *,
        requested_permission: str,
        request_id: str,
        trace_id: str,
        edge_id: str | None = None,
        resource_id: str | None = None,
    ) -> ApprovedOperationResult:
        """Verify a signed approval before forwarding its exact operation.

        The approval's signed issuer and subject determine the gateway
        identities. The operation is snapshotted once, verified, and then
        passed unchanged to the interaction gateway. A failed approval is
        audited and never reaches an agent handler.
        """
        if (
            self._approval_security_engine is None
            or self._approval_event_sink is None
        ):
            raise RuntimeError("Approval-protected operations are disabled")
        if not isinstance(operation, Mapping):
            raise TypeError("operation must be a mapping")

        operation_snapshot = deepcopy(dict(operation))
        if isinstance(approval, Approval):
            subject_runtime_id = approval.subject_runtime_id
            issuer_runtime_id = approval.issuer_runtime_id
        else:
            subject_runtime_id = ""
            issuer_runtime_id = ""

        decision = self._approval_security_engine.verify_and_consume(
            approval,
            expected_operation=operation_snapshot,
            request_id=request_id,
            trace_id=trace_id,
            subject_runtime_id=subject_runtime_id,
        )

        # Keep the durable decision record metadata-only. Never record the
        # operation body, signature, or private-key material. The event sink
        # is fail-closed: gateway execution cannot proceed if auditing fails.
        resolved_edge_id = edge_id if isinstance(edge_id, str) and edge_id.strip() else None
        if resolved_edge_id is None and issuer_runtime_id and subject_runtime_id:
            try:
                src_log = self._registry.get(issuer_runtime_id).logical_agent_id
                dst_log = self._registry.get(subject_runtime_id).logical_agent_id
                resolved_edge_id = f"edge-{src_log}-{dst_log}"
            except KeyError:
                resolved_edge_id = f"edge-{issuer_runtime_id}-{subject_runtime_id}"
        if resolved_edge_id is None:
            resolved_edge_id = "default-edge"

        event = {
            "event_id": str(uuid4()),
            "event_type": "APPROVAL_VERIFICATION",
            "schema_version": "1.0",
            "timestamp": utc_now(),
            "edge_id": resolved_edge_id,
            "approval_id": (
                approval.approval_id
                if isinstance(approval, Approval)
                and isinstance(approval.approval_id, str)
                else None
            ),
            "issuer_runtime_id": issuer_runtime_id or None,
            "subject_runtime_id": subject_runtime_id or None,
            "request_id": request_id,
            "trace_id": trace_id,
            "operation_hash": decision.operation_hash,
            "decision": "ALLOW" if decision.allowed else "DENY",
            "decision_reason": decision.reason,
        }
        self._approval_event_sink(event)

        if not decision.allowed:
            return ApprovedOperationResult(
                approval_decision=decision,
                interaction_result=None,
            )

        interaction = self._interaction_submitter(
            issuer_runtime_id,
            subject_runtime_id,
            operation_snapshot,
            requested_permission=requested_permission,
            action="EXECUTE_APPROVED_OPERATION",
            request_id=request_id,
            trace_id=trace_id,
            edge_id=resolved_edge_id,
            resource_id=resource_id,
        )
        return ApprovedOperationResult(
            approval_decision=decision,
            interaction_result=interaction,
        )
