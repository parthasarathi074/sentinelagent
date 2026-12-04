"""Encrypted, explicitly resumed workflow stages using the existing Sentinel gateway."""

import os
import re
import sqlite3
from collections.abc import Callable
from pathlib import Path
from typing import Any, TypedDict

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from sentinelagent.orchestrator import LocalAgentOrchestrator


class _WorkflowState(TypedDict, total=False):
    workflow_id: str
    message: str
    status: str
    source_runtime_id: str
    ingest_result: dict
    result: dict


class _CheckpointSerializer:
    def __init__(self, key: bytes) -> None:
        from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer

        if len(key) != 32:
            raise ValueError("Workflow checkpoints require a 32-byte key")
        self._cipher = AESGCM(key)
        self._serializer = JsonPlusSerializer()

    def dumps_typed(self, value: Any) -> tuple[str, bytes]:
        kind, plain = self._serializer.dumps_typed(value)
        version = f"aesgcm1:{kind}"
        nonce = os.urandom(12)
        return version, nonce + self._cipher.encrypt(nonce, plain, version.encode())

    def loads_typed(self, item: tuple[str, bytes]) -> Any:
        version, ciphertext = item
        if not version.startswith("aesgcm1:") or len(ciphertext) < 28:
            raise ValueError("Unsupported workflow checkpoint encoding")
        plain = self._cipher.decrypt(ciphertext[:12], ciphertext[12:], version.encode())
        return self._serializer.loads_typed((version.split(":", 1)[1], plain))


class CheckpointWorkflow:
    """Pause a trusted message workflow before execution and require an operator decision."""

    def __init__(
        self,
        orchestrator: LocalAgentOrchestrator,
        path: Path,
        encryption_key: bytes,
        audit: Callable[[dict[str, Any]], Any],
    ) -> None:
        from langgraph.checkpoint.sqlite import SqliteSaver
        from langgraph.graph import END, START, StateGraph
        from langgraph.types import interrupt

        serializer = _CheckpointSerializer(encryption_key)
        self._connection = sqlite3.connect(path, check_same_thread=False)
        self._lock = sqlite3.connect(path.with_suffix(".lock.sqlite3"), timeout=10)
        self._audit = audit

        def stage(state: _WorkflowState) -> _WorkflowState:
            runtime_id, output = orchestrator.stage_message(state["message"])
            return {"source_runtime_id": runtime_id, "ingest_result": output}

        def review(state: _WorkflowState) -> _WorkflowState:
            allowed = interrupt({"workflow_id": state["workflow_id"], "stage": "validate_message"})
            return {"status": "APPROVED" if allowed is True else "REJECTED"}

        def validate(state: _WorkflowState) -> _WorkflowState:
            workflow_id = state["workflow_id"]
            try:
                result = orchestrator.validate_staged_message(
                    state["source_runtime_id"], state["ingest_result"],
                    request_id=f"workflow:{workflow_id}", trace_id=workflow_id,
                )
            except PermissionError:
                return {"status": "DENIED"}
            return {
                "status": "COMPLETED" if result.accepted else "DENIED",
                "result": result.validation_result or {},
            }

        builder = StateGraph(_WorkflowState)
        builder.add_node("stage", stage)
        builder.add_node("review", review)
        builder.add_node("validate", validate)
        builder.add_edge(START, "stage")
        builder.add_edge("stage", "review")
        builder.add_conditional_edges(
            "review", lambda state: "validate" if state["status"] == "APPROVED" else END
        )
        builder.add_edge("validate", END)
        self._graph = builder.compile(checkpointer=SqliteSaver(self._connection, serde=serializer))

    @staticmethod
    def _config(workflow_id: str) -> dict[str, Any]:
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", workflow_id):
            raise ValueError("Invalid workflow ID")
        return {"configurable": {"thread_id": workflow_id}}

    def start(self, workflow_id: str, message: str) -> dict[str, Any]:
        config = self._config(workflow_id)
        if not isinstance(message, str) or len(message.encode("utf-8")) > 65536:
            raise ValueError("Workflow message must be a string of at most 64 KiB")
        with self._lock:
            self._lock.execute("BEGIN IMMEDIATE")
            if self._graph.get_state(config).values:
                raise ValueError("Workflow ID already exists")
            self._graph.invoke({"workflow_id": workflow_id, "message": message}, config)
            self._audit({"event_type": "WORKFLOW_PAUSED", "workflow_id": workflow_id})
        return {"workflow_id": workflow_id, "status": "WAITING_FOR_APPROVAL"}

    def resume(self, workflow_id: str, approve: bool) -> dict[str, Any]:
        from langgraph.types import Command

        if type(approve) is not bool:
            raise ValueError("An explicit workflow decision is required")
        config = self._config(workflow_id)
        with self._lock:
            self._lock.execute("BEGIN IMMEDIATE")
            saved = self._graph.get_state(config)
            if not any(task.name == "review" and task.interrupts for task in saved.tasks):
                raise ValueError("Workflow has no pending approval")
            self._audit({
                "event_type": "WORKFLOW_OPERATOR_DECISION",
                "workflow_id": workflow_id,
                "approved": approve,
            })
            state = self._graph.invoke(Command(resume=approve), config)
            self._audit({
                "event_type": "WORKFLOW_FINISHED",
                "workflow_id": workflow_id,
                "status": state["status"],
            })
        return {key: state[key] for key in ("workflow_id", "status", "result") if key in state}

    def close(self) -> None:
        self._connection.close()
        self._lock.close()
