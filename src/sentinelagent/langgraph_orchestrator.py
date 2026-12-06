"""LangGraph-based workflow orchestration preserving Sentinel security enforcement."""
from __future__ import annotations

import json
import random
import sqlite3
from collections.abc import Callable, Iterator, Mapping, Sequence
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from threading import RLock
from typing import Any, TypedDict
from uuid import uuid4

from langgraph.checkpoint.base import (
    WRITES_IDX_MAP,
    BaseCheckpointSaver,
    ChannelVersions,
    Checkpoint,
    CheckpointMetadata,
    CheckpointTuple,
    get_checkpoint_id,
    get_checkpoint_metadata,
)
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, StateGraph

from .agent_runtime import AgentExecutor, AgentNotActiveError
from .approval_security import Approval, ApprovalDecision, ApprovalSecurityEngine
from .interaction_gateway import InteractionResult
from .models import AgentRecord, AgentStatus, EdgeDecision, EdgeResult, utc_now
from .orchestrator import (
    ApprovedOperationResult,
    InteractionSubmitter,
    MessageWorkflowResult,
)
from .registry import AgentRegistry
from .temporary_agents import TEMPORARY_AGENT_RESPONSE_PERMISSIONS

OrchestrationEventSink = Callable[[dict[str, Any]], None]

_RETRYABLE_EXCEPTIONS = (RuntimeError, TimeoutError, OSError, ConnectionError)


class WorkflowCancelledError(RuntimeError):
    """Raised or recorded when an orchestration workflow is cancelled."""


class OrchestrationInputError(ValueError):
    """Raised when orchestration task inputs are invalid."""


@dataclass(frozen=True)
class OrchestrationExecutionResult:
    """Detailed outcome of a LangGraph-orchestrated execution."""

    workflow_id: str
    request_id: str
    trace_id: str
    status: str
    accepted: bool
    attempts: int
    step_history: tuple[str, ...]
    ingest_result: dict[str, Any] | None = None
    interaction_result: InteractionResult | None = None
    approval_decision: ApprovalDecision | None = None
    error_type: str | None = None
    error_message: str | None = None


class _MessageWorkflowState(TypedDict, total=False):
    workflow_id: str
    request_id: str
    trace_id: str
    edge_id: str | None
    resource_id: str | None
    message: Any
    source_role: str
    target_role: str
    source_logical_id: str | None
    source_runtime_id: str | None
    target_logical_id: str | None
    target_runtime_id: str | None
    requested_permission: str | None
    action: str
    max_retries: int
    attempt: int
    status: str
    ingest_result: dict[str, Any] | None
    interaction_allowed: bool | None
    request_decision: str | None
    request_reason: str | None
    request_event: dict[str, Any] | None
    response_decision: str | None
    response_reason: str | None
    response_event: dict[str, Any] | None
    response_payload: dict[str, Any] | None
    request_snapshot_hash: str | None
    response_snapshot_hash: str | None
    error_type: str | None
    error_message: str | None
    cancelled: bool
    step_history: list[str]


class _ApprovedWorkflowState(TypedDict, total=False):
    workflow_id: str
    request_id: str
    trace_id: str
    edge_id: str | None
    resource_id: str | None
    requested_permission: str
    operation_snapshot: dict[str, Any]
    issuer_runtime_id: str
    subject_runtime_id: str
    approval_dict: dict[str, Any] | None
    approval_allowed: bool | None
    approval_reason: str | None
    approval_id: str | None
    operation_hash: str | None
    max_retries: int
    attempt: int
    status: str
    interaction_allowed: bool | None
    request_decision: str | None
    request_reason: str | None
    request_event: dict[str, Any] | None
    response_decision: str | None
    response_reason: str | None
    response_event: dict[str, Any] | None
    response_payload: dict[str, Any] | None
    request_snapshot_hash: str | None
    response_snapshot_hash: str | None
    error_type: str | None
    error_message: str | None
    cancelled: bool
    step_history: list[str]


class SqliteCheckpointSaver(BaseCheckpointSaver[str]):
    """SQLite-backed LangGraph checkpointer for recoverable execution across restarts."""

    def __init__(self, database_path: str | Path) -> None:
        super().__init__()
        self.database_path = str(database_path)
        if self.database_path != ":memory:":
            Path(self.database_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = RLock()
        self._connection = sqlite3.connect(
            self.database_path,
            timeout=5.0,
            check_same_thread=False,
        )
        self._connection.row_factory = sqlite3.Row
        with self._lock, self._connection:
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS lg_checkpoints (
                    thread_id TEXT NOT NULL,
                    checkpoint_ns TEXT NOT NULL,
                    checkpoint_id TEXT NOT NULL,
                    parent_checkpoint_id TEXT,
                    checkpoint_type TEXT NOT NULL,
                    checkpoint_bytes BLOB NOT NULL,
                    metadata_type TEXT NOT NULL,
                    metadata_bytes BLOB NOT NULL,
                    PRIMARY KEY (thread_id, checkpoint_ns, checkpoint_id)
                )
                """
            )
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS lg_blobs (
                    thread_id TEXT NOT NULL,
                    checkpoint_ns TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    version TEXT NOT NULL,
                    blob_type TEXT NOT NULL,
                    blob_bytes BLOB NOT NULL,
                    PRIMARY KEY (thread_id, checkpoint_ns, channel, version)
                )
                """
            )
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS lg_writes (
                    thread_id TEXT NOT NULL,
                    checkpoint_ns TEXT NOT NULL,
                    checkpoint_id TEXT NOT NULL,
                    task_id TEXT NOT NULL,
                    write_idx INTEGER NOT NULL,
                    channel TEXT NOT NULL,
                    value_type TEXT NOT NULL,
                    value_bytes BLOB NOT NULL,
                    task_path TEXT NOT NULL,
                    PRIMARY KEY (thread_id, checkpoint_ns, checkpoint_id, task_id, write_idx)
                )
                """
            )
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS lg_cancellations (
                    workflow_id TEXT PRIMARY KEY,
                    cancelled_at TEXT NOT NULL
                )
                """
            )

    def mark_cancelled(self, workflow_id: str) -> None:
        with self._lock, self._connection:
            self._connection.execute(
                """
                INSERT INTO lg_cancellations (workflow_id, cancelled_at)
                VALUES (?, ?)
                ON CONFLICT(workflow_id) DO NOTHING
                """,
                (workflow_id, utc_now()),
            )

    def is_cancelled(self, workflow_id: str) -> bool:
        with self._lock:
            row = self._connection.execute(
                "SELECT 1 FROM lg_cancellations WHERE workflow_id = ?",
                (workflow_id,),
            ).fetchone()
            return row is not None

    def _load_blobs(
        self,
        thread_id: str,
        checkpoint_ns: str,
        versions: ChannelVersions,
    ) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for channel, ver in versions.items():
            row = self._connection.execute(
                """
                SELECT blob_type, blob_bytes
                FROM lg_blobs
                WHERE thread_id = ? AND checkpoint_ns = ? AND channel = ? AND version = ?
                """,
                (thread_id, checkpoint_ns, channel, str(ver)),
            ).fetchone()
            if row is None or row["blob_type"] == "empty":
                continue
            result[channel] = self.serde.loads_typed((row["blob_type"], bytes(row["blob_bytes"])))
        return result

    def _ordered_writes(
        self,
        thread_id: str,
        checkpoint_ns: str,
        checkpoint_id: str,
    ) -> list[tuple[str, str, Any]]:
        rows = self._connection.execute(
            """
            SELECT task_id, write_idx, channel, value_type, value_bytes, task_path
            FROM lg_writes
            WHERE thread_id = ? AND checkpoint_ns = ? AND checkpoint_id = ?
            ORDER BY task_path, task_id, write_idx
            """,
            (thread_id, checkpoint_ns, checkpoint_id),
        ).fetchall()
        return [
            (
                row["task_id"],
                row["channel"],
                self.serde.loads_typed((row["value_type"], bytes(row["value_bytes"]))),
            )
            for row in rows
        ]

    def _row_to_tuple(self, row: sqlite3.Row) -> CheckpointTuple:
        thread_id = row["thread_id"]
        checkpoint_ns = row["checkpoint_ns"]
        checkpoint_id = row["checkpoint_id"]
        parent_id = row["parent_checkpoint_id"]
        checkpoint_: Checkpoint = self.serde.loads_typed(
            (row["checkpoint_type"], bytes(row["checkpoint_bytes"]))
        )
        metadata_: CheckpointMetadata = self.serde.loads_typed(
            (row["metadata_type"], bytes(row["metadata_bytes"]))
        )
        return CheckpointTuple(
            config={
                "configurable": {
                    "thread_id": thread_id,
                    "checkpoint_ns": checkpoint_ns,
                    "checkpoint_id": checkpoint_id,
                }
            },
            checkpoint={
                **checkpoint_,
                "channel_values": self._load_blobs(
                    thread_id,
                    checkpoint_ns,
                    checkpoint_["channel_versions"],
                ),
            },
            metadata=metadata_,
            pending_writes=self._ordered_writes(thread_id, checkpoint_ns, checkpoint_id),
            parent_config=(
                {
                    "configurable": {
                        "thread_id": thread_id,
                        "checkpoint_ns": checkpoint_ns,
                        "checkpoint_id": parent_id,
                    }
                }
                if parent_id
                else None
            ),
        )

    def get_tuple(self, config: RunnableConfig) -> CheckpointTuple | None:
        thread_id: str = config["configurable"]["thread_id"]
        checkpoint_ns: str = config["configurable"].get("checkpoint_ns", "")
        checkpoint_id = get_checkpoint_id(config)
        with self._lock:
            if checkpoint_id:
                row = self._connection.execute(
                    """
                    SELECT * FROM lg_checkpoints
                    WHERE thread_id = ? AND checkpoint_ns = ? AND checkpoint_id = ?
                    """,
                    (thread_id, checkpoint_ns, checkpoint_id),
                ).fetchone()
            else:
                row = self._connection.execute(
                    """
                    SELECT * FROM lg_checkpoints
                    WHERE thread_id = ? AND checkpoint_ns = ?
                    ORDER BY checkpoint_id DESC
                    LIMIT 1
                    """,
                    (thread_id, checkpoint_ns),
                ).fetchone()
            return self._row_to_tuple(row) if row is not None else None

    def list(
        self,
        config: RunnableConfig | None,
        *,
        filter: dict[str, Any] | None = None,
        before: RunnableConfig | None = None,
        limit: int | None = None,
    ) -> Iterator[CheckpointTuple]:
        clauses: list[str] = []
        params: list[Any] = []
        if config is not None:
            clauses.append("thread_id = ?")
            params.append(config["configurable"]["thread_id"])
            if "checkpoint_ns" in config["configurable"]:
                clauses.append("checkpoint_ns = ?")
                params.append(config["configurable"]["checkpoint_ns"])
            if cp_id := get_checkpoint_id(config):
                clauses.append("checkpoint_id = ?")
                params.append(cp_id)
        if before is not None and (before_id := get_checkpoint_id(before)):
            clauses.append("checkpoint_id < ?")
            params.append(before_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._connection.execute(
                f"SELECT * FROM lg_checkpoints {where} ORDER BY checkpoint_id DESC",
                params,
            ).fetchall()
            results: list[CheckpointTuple] = []
            for row in rows:
                tup = self._row_to_tuple(row)
                if filter and not all(tup.metadata.get(k) == v for k, v in filter.items()):
                    continue
                results.append(tup)
                if limit is not None and len(results) >= limit:
                    break
        yield from results

    def put(
        self,
        config: RunnableConfig,
        checkpoint: Checkpoint,
        metadata: CheckpointMetadata,
        new_versions: ChannelVersions,
    ) -> RunnableConfig:
        copied = checkpoint.copy()
        thread_id = config["configurable"]["thread_id"]
        checkpoint_ns = config["configurable"].get("checkpoint_ns", "")
        values: dict[str, Any] = copied.pop("channel_values")  # type: ignore[misc]
        cp_type, cp_bytes = self.serde.dumps_typed(copied)
        md_type, md_bytes = self.serde.dumps_typed(get_checkpoint_metadata(config, metadata))
        parent_id = config["configurable"].get("checkpoint_id")

        with self._lock, self._connection:
            for channel, ver in new_versions.items():
                if channel in values:
                    b_type, b_bytes = self.serde.dumps_typed(values[channel])
                else:
                    b_type, b_bytes = "empty", b""
                self._connection.execute(
                    """
                    INSERT OR REPLACE INTO lg_blobs
                        (thread_id, checkpoint_ns, channel, version, blob_type, blob_bytes)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (thread_id, checkpoint_ns, channel, str(ver), b_type, b_bytes),
                )
            self._connection.execute(
                """
                INSERT OR REPLACE INTO lg_checkpoints (
                    thread_id, checkpoint_ns, checkpoint_id, parent_checkpoint_id,
                    checkpoint_type, checkpoint_bytes, metadata_type, metadata_bytes
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    thread_id,
                    checkpoint_ns,
                    checkpoint["id"],
                    parent_id,
                    cp_type,
                    cp_bytes,
                    md_type,
                    md_bytes,
                ),
            )
        return {
            "configurable": {
                "thread_id": thread_id,
                "checkpoint_ns": checkpoint_ns,
                "checkpoint_id": checkpoint["id"],
            }
        }

    def put_writes(
        self,
        config: RunnableConfig,
        writes: Sequence[tuple[str, Any]],
        task_id: str,
        task_path: str = "",
    ) -> None:
        thread_id = config["configurable"]["thread_id"]
        checkpoint_ns = config["configurable"].get("checkpoint_ns", "")
        checkpoint_id = config["configurable"]["checkpoint_id"]
        with self._lock, self._connection:
            for idx, (channel, value) in enumerate(writes):
                write_idx = WRITES_IDX_MAP.get(channel, idx)
                if write_idx >= 0:
                    existing = self._connection.execute(
                        """
                        SELECT 1 FROM lg_writes
                        WHERE thread_id = ? AND checkpoint_ns = ? AND checkpoint_id = ?
                          AND task_id = ? AND write_idx = ?
                        """,
                        (thread_id, checkpoint_ns, checkpoint_id, task_id, write_idx),
                    ).fetchone()
                    if existing is not None:
                        continue
                v_type, v_bytes = self.serde.dumps_typed(value)
                self._connection.execute(
                    """
                    INSERT OR REPLACE INTO lg_writes (
                        thread_id, checkpoint_ns, checkpoint_id,
                        task_id, write_idx, channel, value_type, value_bytes, task_path
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        thread_id,
                        checkpoint_ns,
                        checkpoint_id,
                        task_id,
                        write_idx,
                        channel,
                        v_type,
                        v_bytes,
                        task_path,
                    ),
                )

    def delete_thread(self, thread_id: str) -> None:
        with self._lock, self._connection:
            for table in ("lg_checkpoints", "lg_blobs", "lg_writes"):
                self._connection.execute(f"DELETE FROM {table} WHERE thread_id = ?", (thread_id,))

    def get_next_version(self, current: str | None, channel: None) -> str:
        if current is None:
            current_v = 0
        elif isinstance(current, int):
            current_v = current
        else:
            current_v = int(str(current).split(".")[0])
        return f"{current_v + 1:032}.{random.random():016}"

    def close(self) -> None:
        with self._lock:
            self._connection.close()


# Type alias used in SqliteCheckpointSaver annotations
RunnableConfig = Mapping[str, Any]


class LangGraphAgentOrchestrator:
    """LangGraph StateGraph orchestrator enforcing Sentinel gateway mediation.

    Every agent-to-agent handoff passes through ``interaction_submitter``
    (backed by ``InteractionGateway`` and ``SentinelEdge``). Checkpoints are
    persisted per ``workflow_id`` so interrupted executions can recover safely.
    """

    def __init__(
        self,
        registry: AgentRegistry,
        executor: AgentExecutor,
        interaction_submitter: InteractionSubmitter,
        *,
        approval_security_engine: ApprovalSecurityEngine | None = None,
        approval_event_sink: Callable[[dict[str, Any]], None] | None = None,
        orchestration_event_sink: OrchestrationEventSink | None = None,
        checkpoint_database_path: str | Path | None = None,
        max_retries: int = 0,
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
        if orchestration_event_sink is not None and not callable(orchestration_event_sink):
            raise TypeError("orchestration_event_sink must be callable or None")
        if isinstance(max_retries, bool) or not isinstance(max_retries, int) or max_retries < 0:
            raise ValueError("max_retries must be a non-negative integer")

        self._registry = registry
        self._executor = executor
        self._interaction_submitter = interaction_submitter
        self._approval_security_engine = approval_security_engine
        self._approval_event_sink = approval_event_sink
        self._orchestration_event_sink = orchestration_event_sink
        self._max_retries = max_retries

        self._lock = RLock()
        self._cancelled_workflows: set[str] = set()
        self._orchestration_events: list[dict[str, Any]] = []
        self._live_interactions: dict[tuple[str, int], InteractionResult] = {}
        self._live_approval_decisions: dict[str, ApprovalDecision] = {}

        self._owns_checkpointer = checkpoint_database_path is not None
        self._checkpointer: BaseCheckpointSaver[str] = (
            SqliteCheckpointSaver(checkpoint_database_path)
            if checkpoint_database_path is not None
            else InMemorySaver()
        )
        self._message_graph = self._build_message_graph()
        self._approval_graph = self._build_approval_graph()

    def close(self) -> None:
        if self._owns_checkpointer and isinstance(self._checkpointer, SqliteCheckpointSaver):
            self._checkpointer.close()

    @property
    def orchestration_events(self) -> list[dict[str, Any]]:
        """Return copies of recorded orchestration lifecycle events."""
        with self._lock:
            return deepcopy(self._orchestration_events)

    def _resolve_edge_id(
        self,
        edge_id: str | None = None,
        *,
        source_logical_id: str | None = None,
        source_runtime_id: str | None = None,
        target_logical_id: str | None = None,
        target_runtime_id: str | None = None,
    ) -> str:
        """Resolve a guaranteed non-empty logical edge_id for event envelopes."""
        if isinstance(edge_id, str) and edge_id.strip():
            return edge_id.strip()

        src_log = source_logical_id
        dst_log = target_logical_id
        if not src_log and isinstance(source_runtime_id, str) and source_runtime_id.strip():
            try:
                src_log = self._registry.get(source_runtime_id).logical_agent_id
            except KeyError:
                src_log = None
        if not dst_log and isinstance(target_runtime_id, str) and target_runtime_id.strip():
            try:
                dst_log = self._registry.get(target_runtime_id).logical_agent_id
            except KeyError:
                dst_log = None

        if isinstance(src_log, str) and src_log.strip() and isinstance(dst_log, str) and dst_log.strip():
            return f"edge-{src_log}-{dst_log}"
        if (
            isinstance(source_runtime_id, str)
            and source_runtime_id.strip()
            and isinstance(target_runtime_id, str)
            and target_runtime_id.strip()
        ):
            return f"edge-{source_runtime_id}-{target_runtime_id}"
        return "default-edge"

    def _emit_event(
        self,
        event_type: str,
        *,
        workflow_id: str,
        request_id: str,
        trace_id: str,
        edge_id: str | None = None,
        source_logical_id: str | None = None,
        source_runtime_id: str | None = None,
        target_logical_id: str | None = None,
        target_runtime_id: str | None = None,
        status: str | None = None,
        attempt: int | None = None,
        decision: str | None = None,
        reason: str | None = None,
        error_type: str | None = None,
    ) -> None:
        resolved_edge_id = self._resolve_edge_id(
            edge_id,
            source_logical_id=source_logical_id,
            source_runtime_id=source_runtime_id,
            target_logical_id=target_logical_id,
            target_runtime_id=target_runtime_id,
        )
        event = {
            "event_id": str(uuid4()),
            "event_type": event_type,
            "schema_version": "1.0",
            "timestamp": utc_now(),
            "workflow_id": workflow_id,
            "request_id": request_id,
            "trace_id": trace_id,
            "edge_id": resolved_edge_id,
            "source_agent": {
                "logical_id": source_logical_id,
                "runtime_id": source_runtime_id,
            },
            "target_agent": {
                "logical_id": target_logical_id,
                "runtime_id": target_runtime_id,
            },
            "status": status,
            "attempt": attempt,
            "decision": decision,
            "decision_reason": reason,
            "error_type": error_type,
        }
        with self._lock:
            self._orchestration_events.append(event)
        if self._orchestration_event_sink is not None:
            self._orchestration_event_sink(deepcopy(event))

    def _is_cancelled(self, workflow_id: str) -> bool:
        with self._lock:
            if workflow_id in self._cancelled_workflows:
                return True
        if isinstance(self._checkpointer, SqliteCheckpointSaver):
            return self._checkpointer.is_cancelled(workflow_id)
        return False

    def cancel_workflow(self, workflow_id: str) -> bool:
        """Request cancellation for a workflow thread ID."""
        if not isinstance(workflow_id, str) or not workflow_id.strip():
            raise ValueError("workflow_id must be a non-empty string")
        with self._lock:
            already = workflow_id in self._cancelled_workflows
            self._cancelled_workflows.add(workflow_id)
        if isinstance(self._checkpointer, SqliteCheckpointSaver):
            self._checkpointer.mark_cancelled(workflow_id)
        return not already

    def get_workflow_state(self, workflow_id: str) -> dict[str, Any] | None:
        """Return the latest checkpointed state values for ``workflow_id``."""
        if not isinstance(workflow_id, str) or not workflow_id.strip():
            raise ValueError("workflow_id must be a non-empty string")
        tup = self._checkpointer.get_tuple({"configurable": {"thread_id": workflow_id}})
        if tup is None:
            return None
        return deepcopy(tup.checkpoint.get("channel_values", {}))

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

    def _build_message_graph(self):
        graph = StateGraph(_MessageWorkflowState)

        def initiate_task(state: _MessageWorkflowState) -> dict[str, Any]:
            workflow_id = state["workflow_id"]
            history = list(state.get("step_history", []))
            history.append("initiate_task")
            if self._is_cancelled(workflow_id) or state.get("cancelled"):
                self._emit_event(
                    "ORCHESTRATION_CANCELLED",
                    workflow_id=workflow_id,
                    request_id=state["request_id"],
                    trace_id=state["trace_id"],
                    edge_id=state.get("edge_id"),
                    status="CANCELLED",
                )
                return {"status": "CANCELLED", "cancelled": True, "step_history": history}
            self._emit_event(
                "ORCHESTRATION_TASK_INITIATED",
                workflow_id=workflow_id,
                request_id=state["request_id"],
                trace_id=state["trace_id"],
                edge_id=state.get("edge_id"),
                status="INITIATED",
            )
            return {"status": "INITIATED", "step_history": history}

        def select_agents(state: _MessageWorkflowState) -> dict[str, Any]:
            workflow_id = state["workflow_id"]
            history = list(state.get("step_history", []))
            history.append("select_agents")
            if self._is_cancelled(workflow_id) or state.get("cancelled"):
                return {"status": "CANCELLED", "cancelled": True, "step_history": history}

            source_agent = self._active_agent_for_role(state["source_role"])
            target_agent = self._active_agent_for_role(state["target_role"])
            permission = TEMPORARY_AGENT_RESPONSE_PERMISSIONS.get(source_agent.role)
            if permission is None or permission not in source_agent.permissions:
                raise RuntimeError(
                    "The ingest agent does not have its configured outbound permission"
                )
            edge_id = state.get("edge_id") or (
                f"edge-{source_agent.logical_agent_id}-{target_agent.logical_agent_id}"
            )
            self._emit_event(
                "ORCHESTRATION_AGENT_SELECTED",
                workflow_id=workflow_id,
                request_id=state["request_id"],
                trace_id=state["trace_id"],
                edge_id=edge_id,
                source_logical_id=source_agent.logical_agent_id,
                source_runtime_id=source_agent.runtime_agent_id,
                target_logical_id=target_agent.logical_agent_id,
                target_runtime_id=target_agent.runtime_agent_id,
                status="SELECTED",
            )
            return {
                "edge_id": edge_id,
                "source_logical_id": source_agent.logical_agent_id,
                "source_runtime_id": source_agent.runtime_agent_id,
                "target_logical_id": target_agent.logical_agent_id,
                "target_runtime_id": target_agent.runtime_agent_id,
                "requested_permission": permission,
                "status": "SELECTED",
                "step_history": history,
            }

        def execute_source(state: _MessageWorkflowState) -> dict[str, Any]:
            workflow_id = state["workflow_id"]
            history = list(state.get("step_history", []))
            history.append("execute_source")
            if self._is_cancelled(workflow_id) or state.get("cancelled"):
                return {"status": "CANCELLED", "cancelled": True, "step_history": history}

            source_runtime_id = state["source_runtime_id"]
            assert source_runtime_id is not None
            if hasattr(self._executor, "issue_execution_token") and hasattr(
                self._executor, "execute_authorized"
            ):
                ingress_token = self._executor.issue_execution_token(
                    source_runtime_id, purpose="trusted_ingress"
                )
                ingest_result = self._executor.execute_authorized(
                    source_runtime_id,
                    {"message": state.get("message")},
                    execution_token=ingress_token,
                )
            else:
                ingest_result = self._executor.execute(
                    source_runtime_id,
                    {"message": state.get("message")},
                )
            if ingest_result.get("status") != "INGESTED":
                self._emit_event(
                    "ORCHESTRATION_INGEST_REJECTED",
                    workflow_id=workflow_id,
                    request_id=state["request_id"],
                    trace_id=state["trace_id"],
                    edge_id=state.get("edge_id"),
                    source_logical_id=state.get("source_logical_id"),
                    source_runtime_id=source_runtime_id,
                    status="REJECTED",
                    reason=str(ingest_result.get("reason", "rejected")),
                )
                return {
                    "ingest_result": ingest_result,
                    "status": "REJECTED",
                    "step_history": history,
                }
            self._emit_event(
                "ORCHESTRATION_INGEST_COMPLETED",
                workflow_id=workflow_id,
                request_id=state["request_id"],
                trace_id=state["trace_id"],
                edge_id=state.get("edge_id"),
                source_logical_id=state.get("source_logical_id"),
                source_runtime_id=source_runtime_id,
                status="INGESTED",
            )
            return {
                "ingest_result": ingest_result,
                "status": "INGESTED",
                "step_history": history,
            }

        def authorize_and_communicate(state: _MessageWorkflowState) -> dict[str, Any]:
            workflow_id = state["workflow_id"]
            history = list(state.get("step_history", []))
            history.append("authorize_and_communicate")
            if self._is_cancelled(workflow_id) or state.get("cancelled"):
                self._emit_event(
                    "ORCHESTRATION_CANCELLED",
                    workflow_id=workflow_id,
                    request_id=state["request_id"],
                    trace_id=state["trace_id"],
                    edge_id=state.get("edge_id"),
                    status="CANCELLED",
                )
                return {"status": "CANCELLED", "cancelled": True, "step_history": history}

            attempt = int(state.get("attempt", 0)) + 1
            base_request_id = state["request_id"]
            step_request_id = (
                base_request_id if attempt == 1 else f"{base_request_id}:retry-{attempt}"
            )
            ingest_result = state["ingest_result"] or {}
            source_runtime_id = state["source_runtime_id"]
            target_runtime_id = state["target_runtime_id"]
            permission = state["requested_permission"]
            assert source_runtime_id and target_runtime_id and permission

            if attempt > 1:
                self._emit_event(
                    "ORCHESTRATION_STEP_RETRY",
                    workflow_id=workflow_id,
                    request_id=step_request_id,
                    trace_id=state["trace_id"],
                    edge_id=state.get("edge_id"),
                    source_logical_id=state.get("source_logical_id"),
                    source_runtime_id=source_runtime_id,
                    target_logical_id=state.get("target_logical_id"),
                    target_runtime_id=target_runtime_id,
                    status="RETRYING",
                    attempt=attempt,
                )

            try:
                interaction = self._interaction_submitter(
                    source_runtime_id,
                    target_runtime_id,
                    {"message": ingest_result["message"]},
                    requested_permission=permission,
                    action=state.get("action", "SEND_MESSAGE"),
                    request_id=step_request_id,
                    trace_id=state["trace_id"],
                    edge_id=state.get("edge_id"),
                    resource_id=state.get("resource_id"),
                    parent_event_id=base_request_id if attempt > 1 else None,
                    root_event_id=base_request_id,
                    attempt=attempt,
                )
            except _RETRYABLE_EXCEPTIONS as exc:
                self._emit_event(
                    "ORCHESTRATION_STEP_FAILED",
                    workflow_id=workflow_id,
                    request_id=step_request_id,
                    trace_id=state["trace_id"],
                    edge_id=state.get("edge_id"),
                    source_logical_id=state.get("source_logical_id"),
                    source_runtime_id=source_runtime_id,
                    target_logical_id=state.get("target_logical_id"),
                    target_runtime_id=target_runtime_id,
                    status="FAILED",
                    attempt=attempt,
                    error_type=type(exc).__name__,
                )
                return {
                    "attempt": attempt,
                    "status": "RETRY_PENDING" if attempt <= state.get("max_retries", 0) else "FAILED",
                    "error_type": type(exc).__name__,
                    "error_message": str(exc),
                    "step_history": history,
                }
            except Exception as exc:
                self._emit_event(
                    "ORCHESTRATION_STEP_FAILED",
                    workflow_id=workflow_id,
                    request_id=step_request_id,
                    trace_id=state["trace_id"],
                    edge_id=state.get("edge_id"),
                    source_logical_id=state.get("source_logical_id"),
                    source_runtime_id=source_runtime_id,
                    target_logical_id=state.get("target_logical_id"),
                    target_runtime_id=target_runtime_id,
                    status="FAILED",
                    attempt=attempt,
                    error_type=type(exc).__name__,
                )
                return {
                    "attempt": attempt,
                    "status": "FAILED",
                    "error_type": type(exc).__name__,
                    "error_message": str(exc),
                    "step_history": history,
                }

            with self._lock:
                self._live_interactions[(workflow_id, attempt)] = interaction

            allowed = bool(
                interaction.request_result.decision == EdgeDecision.ALLOW
                and interaction.response_result is not None
                and interaction.response_result.decision == EdgeDecision.ALLOW
                and interaction.response_payload is not None
            )
            self._emit_event(
                "ORCHESTRATION_INTERACTION_EXECUTED",
                workflow_id=workflow_id,
                request_id=step_request_id,
                trace_id=state["trace_id"],
                edge_id=state.get("edge_id"),
                source_logical_id=state.get("source_logical_id"),
                source_runtime_id=source_runtime_id,
                target_logical_id=state.get("target_logical_id"),
                target_runtime_id=target_runtime_id,
                status="COMPLETED" if allowed else "DENIED",
                attempt=attempt,
                decision="ALLOW" if allowed else "DENY",
                reason=(
                    interaction.response_result.reason
                    if interaction.response_result is not None
                    else interaction.request_result.reason
                ),
            )
            return {
                "attempt": attempt,
                "status": "COMPLETED" if allowed else "DENIED",
                "interaction_allowed": allowed,
                "request_decision": interaction.request_result.decision.value,
                "request_reason": interaction.request_result.reason,
                "request_event": deepcopy(interaction.request_result.event),
                "response_decision": (
                    interaction.response_result.decision.value
                    if interaction.response_result is not None
                    else None
                ),
                "response_reason": (
                    interaction.response_result.reason
                    if interaction.response_result is not None
                    else None
                ),
                "response_event": (
                    deepcopy(interaction.response_result.event)
                    if interaction.response_result is not None
                    else None
                ),
                "response_payload": deepcopy(interaction.response_payload),
                "request_snapshot_hash": interaction.request_snapshot_hash,
                "response_snapshot_hash": interaction.response_snapshot_hash,
                "error_type": None,
                "error_message": None,
                "step_history": history,
            }

        def finalize(state: _MessageWorkflowState) -> dict[str, Any]:
            history = list(state.get("step_history", []))
            history.append("finalize")
            self._emit_event(
                "ORCHESTRATION_WORKFLOW_FINISHED",
                workflow_id=state["workflow_id"],
                request_id=state["request_id"],
                trace_id=state["trace_id"],
                edge_id=state.get("edge_id"),
                source_logical_id=state.get("source_logical_id"),
                source_runtime_id=state.get("source_runtime_id"),
                target_logical_id=state.get("target_logical_id"),
                target_runtime_id=state.get("target_runtime_id"),
                status=state.get("status"),
                attempt=state.get("attempt"),
                error_type=state.get("error_type"),
            )
            return {"step_history": history}

        def route_after_initiate(state: _MessageWorkflowState) -> str:
            return "finalize" if state.get("status") == "CANCELLED" else "select_agents"

        def route_after_select(state: _MessageWorkflowState) -> str:
            return "finalize" if state.get("status") == "CANCELLED" else "execute_source"

        def route_after_source(state: _MessageWorkflowState) -> str:
            if state.get("status") in {"CANCELLED", "REJECTED"}:
                return "finalize"
            return "authorize_and_communicate"

        def route_after_communicate(state: _MessageWorkflowState) -> str:
            if state.get("status") == "RETRY_PENDING":
                return "authorize_and_communicate"
            return "finalize"

        graph.add_node("initiate_task", initiate_task)
        graph.add_node("select_agents", select_agents)
        graph.add_node("execute_source", execute_source)
        graph.add_node("authorize_and_communicate", authorize_and_communicate)
        graph.add_node("finalize", finalize)

        graph.add_edge(START, "initiate_task")
        graph.add_conditional_edges(
            "initiate_task",
            route_after_initiate,
            {"select_agents": "select_agents", "finalize": "finalize"},
        )
        graph.add_conditional_edges(
            "select_agents",
            route_after_select,
            {"execute_source": "execute_source", "finalize": "finalize"},
        )
        graph.add_conditional_edges(
            "execute_source",
            route_after_source,
            {
                "authorize_and_communicate": "authorize_and_communicate",
                "finalize": "finalize",
            },
        )
        graph.add_conditional_edges(
            "authorize_and_communicate",
            route_after_communicate,
            {
                "authorize_and_communicate": "authorize_and_communicate",
                "finalize": "finalize",
            },
        )
        graph.add_edge("finalize", END)
        return graph.compile(checkpointer=self._checkpointer)

    def _build_approval_graph(self):
        graph = StateGraph(_ApprovedWorkflowState)

        def initiate_approval_task(state: _ApprovedWorkflowState) -> dict[str, Any]:
            workflow_id = state["workflow_id"]
            history = list(state.get("step_history", []))
            history.append("initiate_approval_task")
            if self._is_cancelled(workflow_id) or state.get("cancelled"):
                return {"status": "CANCELLED", "cancelled": True, "step_history": history}
            self._emit_event(
                "ORCHESTRATION_TASK_INITIATED",
                workflow_id=workflow_id,
                request_id=state["request_id"],
                trace_id=state["trace_id"],
                edge_id=state.get("edge_id"),
                source_runtime_id=state.get("issuer_runtime_id"),
                target_runtime_id=state.get("subject_runtime_id"),
                status="INITIATED",
            )
            return {"status": "INITIATED", "step_history": history}

        def verify_approval(state: _ApprovedWorkflowState) -> dict[str, Any]:
            workflow_id = state["workflow_id"]
            history = list(state.get("step_history", []))
            history.append("verify_approval")
            if self._is_cancelled(workflow_id) or state.get("cancelled"):
                return {"status": "CANCELLED", "cancelled": True, "step_history": history}
            assert self._approval_security_engine is not None
            assert self._approval_event_sink is not None

            approval_dict = state.get("approval_dict")
            approval_obj: Any = (
                Approval(**approval_dict) if isinstance(approval_dict, dict) else None
            )
            subject_runtime_id = state.get("subject_runtime_id") or ""
            issuer_runtime_id = state.get("issuer_runtime_id") or ""

            decision = self._approval_security_engine.verify_and_consume(
                approval_obj,
                expected_operation=state["operation_snapshot"],
                request_id=state["request_id"],
                trace_id=state["trace_id"],
                subject_runtime_id=subject_runtime_id,
            )
            with self._lock:
                self._live_approval_decisions[workflow_id] = decision

            # Keep the durable decision record metadata-only and fail-closed.
            resolved_edge_id = self._resolve_edge_id(
                state.get("edge_id"),
                source_runtime_id=issuer_runtime_id,
                target_runtime_id=subject_runtime_id,
            )
            event = {
                "event_id": str(uuid4()),
                "event_type": "APPROVAL_VERIFICATION",
                "schema_version": "1.0",
                "timestamp": utc_now(),
                "edge_id": resolved_edge_id,
                "approval_id": (
                    approval_obj.approval_id
                    if isinstance(approval_obj, Approval)
                    and isinstance(approval_obj.approval_id, str)
                    else None
                ),
                "issuer_runtime_id": issuer_runtime_id or None,
                "subject_runtime_id": subject_runtime_id or None,
                "request_id": state["request_id"],
                "trace_id": state["trace_id"],
                "operation_hash": decision.operation_hash,
                "decision": "ALLOW" if decision.allowed else "DENY",
                "decision_reason": decision.reason,
            }
            self._approval_event_sink(event)

            return {
                "edge_id": resolved_edge_id,
                "approval_allowed": decision.allowed,
                "approval_reason": decision.reason,
                "approval_id": decision.approval_id,
                "operation_hash": decision.operation_hash,
                "status": "APPROVED" if decision.allowed else "DENIED",
                "step_history": history,
            }

        def execute_approved_gateway(state: _ApprovedWorkflowState) -> dict[str, Any]:
            workflow_id = state["workflow_id"]
            history = list(state.get("step_history", []))
            history.append("execute_approved_gateway")
            if self._is_cancelled(workflow_id) or state.get("cancelled"):
                return {"status": "CANCELLED", "cancelled": True, "step_history": history}

            attempt = int(state.get("attempt", 0)) + 1
            base_request_id = state["request_id"]
            step_request_id = (
                base_request_id if attempt == 1 else f"{base_request_id}:retry-{attempt}"
            )
            try:
                interaction = self._interaction_submitter(
                    state["issuer_runtime_id"],
                    state["subject_runtime_id"],
                    state["operation_snapshot"],
                    requested_permission=state["requested_permission"],
                    action="EXECUTE_APPROVED_OPERATION",
                    request_id=step_request_id,
                    trace_id=state["trace_id"],
                    edge_id=state.get("edge_id"),
                    resource_id=state.get("resource_id"),
                )
            except _RETRYABLE_EXCEPTIONS as exc:
                return {
                    "attempt": attempt,
                    "status": "RETRY_PENDING" if attempt <= state.get("max_retries", 0) else "FAILED",
                    "error_type": type(exc).__name__,
                    "error_message": str(exc),
                    "step_history": history,
                }

            with self._lock:
                self._live_interactions[(workflow_id, attempt)] = interaction

            allowed = bool(
                interaction.request_result.decision == EdgeDecision.ALLOW
                and interaction.response_result is not None
                and interaction.response_result.decision == EdgeDecision.ALLOW
                and interaction.response_payload is not None
            )
            return {
                "attempt": attempt,
                "status": "COMPLETED" if allowed else "DENIED",
                "interaction_allowed": allowed,
                "request_decision": interaction.request_result.decision.value,
                "request_reason": interaction.request_result.reason,
                "request_event": deepcopy(interaction.request_result.event),
                "response_decision": (
                    interaction.response_result.decision.value
                    if interaction.response_result is not None
                    else None
                ),
                "response_reason": (
                    interaction.response_result.reason
                    if interaction.response_result is not None
                    else None
                ),
                "response_event": (
                    deepcopy(interaction.response_result.event)
                    if interaction.response_result is not None
                    else None
                ),
                "response_payload": deepcopy(interaction.response_payload),
                "request_snapshot_hash": interaction.request_snapshot_hash,
                "response_snapshot_hash": interaction.response_snapshot_hash,
                "step_history": history,
            }

        def finalize_approval(state: _ApprovedWorkflowState) -> dict[str, Any]:
            history = list(state.get("step_history", []))
            history.append("finalize_approval")
            self._emit_event(
                "ORCHESTRATION_WORKFLOW_FINISHED",
                workflow_id=state["workflow_id"],
                request_id=state["request_id"],
                trace_id=state["trace_id"],
                edge_id=state.get("edge_id"),
                source_runtime_id=state.get("issuer_runtime_id"),
                target_runtime_id=state.get("subject_runtime_id"),
                status=state.get("status"),
                attempt=state.get("attempt"),
                decision="ALLOW" if state.get("approval_allowed") else "DENY",
                reason=state.get("approval_reason"),
                error_type=state.get("error_type"),
            )
            return {"step_history": history}

        def route_after_init(state: _ApprovedWorkflowState) -> str:
            return "finalize_approval" if state.get("status") == "CANCELLED" else "verify_approval"

        def route_after_verify(state: _ApprovedWorkflowState) -> str:
            if state.get("status") == "CANCELLED" or not state.get("approval_allowed"):
                return "finalize_approval"
            return "execute_approved_gateway"

        def route_after_gateway(state: _ApprovedWorkflowState) -> str:
            if state.get("status") == "RETRY_PENDING":
                return "execute_approved_gateway"
            return "finalize_approval"

        graph.add_node("initiate_approval_task", initiate_approval_task)
        graph.add_node("verify_approval", verify_approval)
        graph.add_node("execute_approved_gateway", execute_approved_gateway)
        graph.add_node("finalize_approval", finalize_approval)

        graph.add_edge(START, "initiate_approval_task")
        graph.add_conditional_edges(
            "initiate_approval_task",
            route_after_init,
            {"verify_approval": "verify_approval", "finalize_approval": "finalize_approval"},
        )
        graph.add_conditional_edges(
            "verify_approval",
            route_after_verify,
            {
                "execute_approved_gateway": "execute_approved_gateway",
                "finalize_approval": "finalize_approval",
            },
        )
        graph.add_conditional_edges(
            "execute_approved_gateway",
            route_after_gateway,
            {
                "execute_approved_gateway": "execute_approved_gateway",
                "finalize_approval": "finalize_approval",
            },
        )
        graph.add_edge("finalize_approval", END)
        return graph.compile(checkpointer=self._checkpointer)

    @staticmethod
    def _reconstruct_interaction(state: Mapping[str, Any]) -> InteractionResult | None:
        req_dec = state.get("request_decision")
        if not req_dec:
            return None
        request_result = EdgeResult(
            decision=EdgeDecision(req_dec),
            reason=str(state.get("request_reason") or ""),
            event=deepcopy(state.get("request_event") or {}),
        )
        resp_dec = state.get("response_decision")
        response_result = (
            EdgeResult(
                decision=EdgeDecision(resp_dec),
                reason=str(state.get("response_reason") or ""),
                event=deepcopy(state.get("response_event") or {}),
            )
            if resp_dec
            else None
        )
        return InteractionResult(
            request_result=request_result,
            response_result=response_result,
            response_payload=deepcopy(state.get("response_payload")),
            request_snapshot_hash=state.get("request_snapshot_hash"),
            response_snapshot_hash=state.get("response_snapshot_hash"),
        )

    @staticmethod
    def _validate_id(value: str | None, field: str) -> str:
        if value is None:
            return str(uuid4())
        if not isinstance(value, str) or not value.strip():
            raise OrchestrationInputError(f"{field} must be a non-empty string")
        return value

    def _result_from_message_state(self, final_state: Mapping[str, Any]) -> MessageWorkflowResult:
        status = final_state.get("status")
        if status == "CANCELLED":
            raise WorkflowCancelledError(
                f"Workflow '{final_state['workflow_id']}' was cancelled"
            )
        if status == "FAILED":
            err_type = final_state.get("error_type") or "RuntimeError"
            err_msg = final_state.get("error_message") or "Workflow execution failed"
            if err_type == "AgentNotActiveError":
                raise AgentNotActiveError(err_msg)
            if err_type == "TimeoutError":
                raise TimeoutError(err_msg)
            if err_type == "ValueError":
                raise ValueError(err_msg)
            raise RuntimeError(err_msg)

        workflow_id = final_state["workflow_id"]
        attempt = int(final_state.get("attempt", 0))
        with self._lock:
            interaction = self._live_interactions.pop((workflow_id, attempt), None)
        if interaction is None:
            interaction = self._reconstruct_interaction(final_state)

        return MessageWorkflowResult(
            ingest_result=deepcopy(final_state.get("ingest_result") or {}),
            interaction_result=interaction,
        )

    def run_message_workflow(
        self,
        message: Any,
        *,
        request_id: str | None = None,
        trace_id: str | None = None,
        edge_id: str | None = None,
        resource_id: str | None = None,
        workflow_id: str | None = None,
        max_retries: int | None = None,
        source_role: str = "ingest",
        target_role: str = "validator",
    ) -> MessageWorkflowResult:
        """Ingest a message and route it to validation via LangGraph + Sentinel."""
        resolved_request_id = self._validate_id(request_id, "request_id")
        resolved_trace_id = self._validate_id(trace_id, "trace_id")
        resolved_workflow_id = self._validate_id(workflow_id, "workflow_id")
        if not isinstance(source_role, str) or not source_role.strip():
            raise OrchestrationInputError("source_role must be a non-empty string")
        if not isinstance(target_role, str) or not target_role.strip():
            raise OrchestrationInputError("target_role must be a non-empty string")
        retries = self._max_retries if max_retries is None else max_retries
        if isinstance(retries, bool) or not isinstance(retries, int) or retries < 0:
            raise OrchestrationInputError("max_retries must be a non-negative integer")

        try:
            json.dumps(message, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise OrchestrationInputError("message must be JSON-serializable") from exc

        initial_state: _MessageWorkflowState = {
            "workflow_id": resolved_workflow_id,
            "request_id": resolved_request_id,
            "trace_id": resolved_trace_id,
            "edge_id": edge_id,
            "resource_id": resource_id,
            "message": deepcopy(message),
            "source_role": source_role,
            "target_role": target_role,
            "action": "SEND_MESSAGE",
            "max_retries": retries,
            "attempt": 0,
            "cancelled": False,
            "step_history": [],
        }
        final_state = self._message_graph.invoke(
            initial_state,
            {"configurable": {"thread_id": resolved_workflow_id}},
        )
        return self._result_from_message_state(final_state)

    def resume_workflow(self, workflow_id: str) -> MessageWorkflowResult:
        """Recover and resume an interrupted message workflow from its latest checkpoint."""
        if not isinstance(workflow_id, str) or not workflow_id.strip():
            raise ValueError("workflow_id must be a non-empty string")
        config = {"configurable": {"thread_id": workflow_id}}
        tup = self._checkpointer.get_tuple(config)
        if tup is None:
            raise KeyError(f"Unknown workflow_id: {workflow_id}")

        values = dict(tup.checkpoint.get("channel_values", {}))
        status = values.get("status")
        if status in {"COMPLETED", "DENIED", "REJECTED"}:
            return self._result_from_message_state(values)
        if self._is_cancelled(workflow_id) or status == "CANCELLED":
            raise WorkflowCancelledError(f"Workflow '{workflow_id}' was cancelled")

        self._emit_event(
            "ORCHESTRATION_WORKFLOW_RESUMED",
            workflow_id=workflow_id,
            request_id=str(values.get("request_id", "")),
            trace_id=str(values.get("trace_id", "")),
            edge_id=values.get("edge_id"),
            status=str(status),
            attempt=values.get("attempt"),
        )
        # Re-invoke from checkpointed state; if interrupted mid-graph, LangGraph
        # continues from the next pending node, or if failed before completion,
        # re-run remaining stage preserving trace_id and workflow_id.
        state_snap = self._message_graph.get_state(config)
        if state_snap.next:
            final_state = self._message_graph.invoke(None, config)
        else:
            # Previously stopped in FAILED/INITIATED/INGESTED state without pending tasks:
            # clear transient failure and retry from the checkpointed task.
            resumed_input: _MessageWorkflowState = {
                "workflow_id": workflow_id,
                "request_id": values["request_id"],
                "trace_id": values["trace_id"],
                "edge_id": values.get("edge_id"),
                "resource_id": values.get("resource_id"),
                "message": deepcopy(values.get("message")),
                "source_role": values.get("source_role", "ingest"),
                "target_role": values.get("target_role", "validator"),
                "action": values.get("action", "SEND_MESSAGE"),
                "max_retries": int(values.get("max_retries", self._max_retries)),
                "attempt": int(values.get("attempt", 0)),
                "cancelled": False,
                "step_history": list(values.get("step_history", [])),
            }
            final_state = self._message_graph.invoke(resumed_input, config)
        return self._result_from_message_state(final_state)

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
        workflow_id: str | None = None,
        max_retries: int | None = None,
    ) -> ApprovedOperationResult:
        """Verify a signed approval and execute the operation through LangGraph + Sentinel."""
        if (
            self._approval_security_engine is None
            or self._approval_event_sink is None
        ):
            raise RuntimeError("Approval-protected operations are disabled")
        if not isinstance(operation, Mapping):
            raise TypeError("operation must be a mapping")

        resolved_request_id = self._validate_id(request_id, "request_id")
        resolved_trace_id = self._validate_id(trace_id, "trace_id")
        resolved_workflow_id = self._validate_id(workflow_id, "workflow_id")
        retries = self._max_retries if max_retries is None else max_retries

        operation_snapshot = deepcopy(dict(operation))
        if isinstance(approval, Approval):
            subject_runtime_id = approval.subject_runtime_id
            issuer_runtime_id = approval.issuer_runtime_id
            approval_dict = {
                "approval_id": approval.approval_id,
                "issuer_runtime_id": approval.issuer_runtime_id,
                "subject_runtime_id": approval.subject_runtime_id,
                "request_id": approval.request_id,
                "trace_id": approval.trace_id,
                "operation_hash": approval.operation_hash,
                "issued_at": approval.issued_at,
                "expires_at": approval.expires_at,
                "signature": approval.signature,
            }
        else:
            subject_runtime_id = ""
            issuer_runtime_id = ""
            approval_dict = None

        initial_state: _ApprovedWorkflowState = {
            "workflow_id": resolved_workflow_id,
            "request_id": resolved_request_id,
            "trace_id": resolved_trace_id,
            "edge_id": edge_id,
            "resource_id": resource_id,
            "requested_permission": requested_permission,
            "operation_snapshot": operation_snapshot,
            "issuer_runtime_id": issuer_runtime_id,
            "subject_runtime_id": subject_runtime_id,
            "approval_dict": approval_dict,
            "max_retries": retries,
            "attempt": 0,
            "cancelled": False,
            "step_history": [],
        }
        final_state = self._approval_graph.invoke(
            initial_state,
            {"configurable": {"thread_id": resolved_workflow_id}},
        )

        if final_state.get("status") == "CANCELLED":
            raise WorkflowCancelledError(
                f"Workflow '{resolved_workflow_id}' was cancelled"
            )
        if final_state.get("status") == "FAILED":
            raise RuntimeError(final_state.get("error_message") or "Approved workflow failed")

        with self._lock:
            decision = self._live_approval_decisions.pop(resolved_workflow_id, None)
            attempt = int(final_state.get("attempt", 0))
            interaction = self._live_interactions.pop((resolved_workflow_id, attempt), None)

        if decision is None:
            decision = ApprovalDecision(
                allowed=bool(final_state.get("approval_allowed")),
                reason=str(final_state.get("approval_reason") or "DENIED"),
                approval_id=final_state.get("approval_id"),
                operation_hash=final_state.get("operation_hash"),
            )
        if interaction is None and final_state.get("request_decision"):
            interaction = self._reconstruct_interaction(final_state)

        return ApprovedOperationResult(
            approval_decision=decision,
            interaction_result=interaction,
        )
